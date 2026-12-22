//! Classic BPF instructions and a builder that resolves forward jumps between labels.

use crate::error::ConfinementError;

// Classic BPF opcodes (<linux/bpf_common.h>)
pub(super) const BPF_LD_W_ABS: u16 = 0x20;
pub(super) const BPF_JMP_JA: u16 = 0x05;
pub(super) const BPF_JMP_JEQ_K: u16 = 0x15;
pub(super) const BPF_JMP_JGE_K: u16 = 0x35;
pub(super) const BPF_JMP_JSET_K: u16 = 0x45;
pub(super) const BPF_RET_K: u16 = 0x06;

const BPF_MAXINSNS: usize = 4096;

/// Operand of a comparison with the pid of the confined process until that pid is known.
/// No process has this pid.
const UNKNOWN_PID: u32 = 0;

/// Binary representation of Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub operand: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Label {
    SkipClone,
    SkipSocketpair,
    SkipPrctl,
    SkipPrlimit,
    SkipSocket,
    SkipIoctl,
    SkipOpen,
    SkipOpenat,
    OpenFlags,
    OpenForWriting,
    SkipKill,
    SkipFcntl,
    OwnPid,
    SkipOwnPid,
    Allow,
    Eperm,
    Enosys,
    Kill,
}

#[derive(Debug, Clone, Copy)]
enum PendingInsn {
    Raw(SockFilter),
    JumpCond {
        code: u16,
        operand: u32,
        jt: JumpTarget,
        jf: JumpTarget,
    },
    JumpAlways(Label),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum JumpTarget {
    Next,
    Label(Label),
}

/// A finished filter program.
pub(super) struct BpfProgram {
    pub(super) insns: Vec<SockFilter>,
    /// Positions of the instructions that compare with the pid of the confined process.
    pub(super) own_pid_checks: Vec<usize>,
}

pub(super) struct BpfBuilder {
    insns: Vec<PendingInsn>,
    labels: Vec<(Label, usize)>,
    own_pid_checks: Vec<usize>,
}

impl BpfBuilder {
    pub(super) fn new() -> Self {
        Self {
            insns: Vec::with_capacity(192),
            labels: Vec::new(),
            own_pid_checks: Vec::new(),
        }
    }

    pub(super) fn bind(&mut self, label: Label) {
        self.labels.push((label, self.insns.len()));
    }

    pub(super) fn ld_abs(&mut self, offset: u32) {
        self.insns.push(PendingInsn::Raw(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            operand: offset,
        }));
    }

    pub(super) fn ret(&mut self, val: u32) {
        self.insns.push(PendingInsn::Raw(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            operand: val,
        }));
    }

    pub(super) fn jeq(&mut self, operand: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn::JumpCond {
            code: BPF_JMP_JEQ_K,
            operand,
            jt,
            jf,
        });
    }

    /// Compare with the pid of the confined process, which is filled in after the fork.
    pub(super) fn jeq_own_pid(&mut self, jt: JumpTarget, jf: JumpTarget) {
        self.own_pid_checks.push(self.insns.len());
        self.jeq(UNKNOWN_PID, jt, jf);
    }

    pub(super) fn jge(&mut self, operand: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn::JumpCond {
            code: BPF_JMP_JGE_K,
            operand,
            jt,
            jf,
        });
    }

    pub(super) fn jset(&mut self, operand: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn::JumpCond {
            code: BPF_JMP_JSET_K,
            operand,
            jt,
            jf,
        });
    }

    pub(super) fn ja(&mut self, target: Label) {
        self.insns.push(PendingInsn::JumpAlways(target));
    }

    fn label_position(&self, label: Label) -> Result<usize, ConfinementError> {
        self.labels
            .iter()
            .find(|(bound, _)| *bound == label)
            .map(|(_, position)| *position)
            .ok_or_else(|| ConfinementError::SeccompProgramError {
                reason: format!("unbound BPF label {label:?}"),
            })
    }

    fn resolve_rel(&self, from_pc: usize, target: JumpTarget) -> Result<u8, ConfinementError> {
        match target {
            JumpTarget::Next => Ok(0),
            JumpTarget::Label(lbl) => {
                let dst = self.label_position(lbl)?;
                if dst <= from_pc {
                    return Err(ConfinementError::SeccompProgramError {
                        reason: format!("non-forward BPF jump from {from_pc} to {dst}"),
                    });
                }
                let delta = dst - from_pc - 1;
                u8::try_from(delta).map_err(|_| ConfinementError::SeccompProgramError {
                    reason: format!(
                        "BPF conditional jump offset {delta} exceeds u8::MAX (from {from_pc} to {dst})"
                    ),
                })
            }
        }
    }

    pub(super) fn finish(self) -> Result<BpfProgram, ConfinementError> {
        if self.insns.len() > BPF_MAXINSNS {
            return Err(ConfinementError::SeccompProgramError {
                reason: format!(
                    "BPF program length {} exceeds BPF_MAXINSNS ({BPF_MAXINSNS})",
                    self.insns.len()
                ),
            });
        }
        let mut out = Vec::with_capacity(self.insns.len());
        for (pc, insn) in self.insns.iter().enumerate() {
            match *insn {
                PendingInsn::Raw(sf) => out.push(sf),
                PendingInsn::JumpCond {
                    code,
                    operand,
                    jt,
                    jf,
                } => {
                    let true_offset = self.resolve_rel(pc, jt)?;
                    let false_offset = self.resolve_rel(pc, jf)?;
                    out.push(SockFilter {
                        code,
                        jt: true_offset,
                        jf: false_offset,
                        operand,
                    });
                }
                PendingInsn::JumpAlways(lbl) => {
                    let dst = self.label_position(lbl)?;
                    if dst <= pc {
                        return Err(ConfinementError::SeccompProgramError {
                            reason: format!("non-forward BPF JA from {pc} to {dst}"),
                        });
                    }
                    let delta = u32::try_from(dst - pc - 1).map_err(|_| {
                        ConfinementError::SeccompProgramError {
                            reason: "BPF JA offset overflow".to_owned(),
                        }
                    })?;
                    out.push(SockFilter {
                        code: BPF_JMP_JA,
                        jt: 0,
                        jf: 0,
                        operand: delta,
                    });
                }
            }
        }
        Ok(BpfProgram {
            insns: out,
            own_pid_checks: self.own_pid_checks,
        })
    }
}
