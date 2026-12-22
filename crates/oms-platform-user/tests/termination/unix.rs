//! Signals change the whole process, so there is a single test.

use std::{
    future::Future,
    pin::pin,
    task::{Context, Waker},
};

use oms_platform_user::Termination;

fn raise(signal: libc::c_int) {
    // SAFETY: raise has no memory requirements. Every signal sent here is ignored or handled.
    assert_eq!(unsafe { libc::raise(signal) }, 0);
}

#[tokio::test]
async fn an_ignored_signal_stays_ignored_and_another_one_ends_the_wait() {
    // SAFETY: SIG_IGN is a valid action, and no other thread of this process changes it.
    unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    let mut termination = Termination::listen().unwrap();

    // SAFETY: as above. The call returns the action that was set before.
    let previous = unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    assert_eq!(previous, libc::SIG_IGN);
    raise(libc::SIGHUP);
    {
        let received = pin!(termination.received());
        let mut context = Context::from_waker(Waker::noop());
        assert!(received.poll(&mut context).is_pending());
    }

    raise(libc::SIGTERM);
    termination.received().await;
}
