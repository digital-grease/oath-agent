//! One host works in a data directory at a time: each runs recovery when it
//! starts, and recovery ends as lost what no live host runs.

use crate::common;

use common::Harness;
use oath_daemon::{Daemon, DaemonConfig};
use oath_protocol::transport::Endpoint;
use oath_runtime::{ModelSource, RuntimeConfig};

// A second daemon over a data directory one already serves is refused before
// it recovers anything; once the first has stopped, one may start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_host_over_one_data_directory_is_refused_until_the_first_stops() {
    let harness = Harness::start().await;
    let data_dir = harness.data_dir();
    std::fs::create_dir_all(data_dir.join("workspace")).unwrap();
    let config = || {
        DaemonConfig::new(
            Endpoint::unix(data_dir.join("second.sock")),
            data_dir.clone(),
            RuntimeConfig::new(
                data_dir.join("workspace"),
                ModelSource::Scripted {
                    script: "{\"turns\":[]}".into(),
                },
            )
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests()),
        )
    };
    match Daemon::open(&config()) {
        Err(error) => assert!(error.to_string().contains("another oath host"), "{error}"),
        Ok(_) => panic!("a second host opened beside the first"),
    }
    // Stopped, it lets the next host start over the same directory: a
    // restart opens there, and is itself the one a second is refused beside.
    let restarted = harness.restart_with("{\"turns\":[]}").await;
    assert!(
        Daemon::open(&config()).is_err(),
        "and the new host holds it"
    );
    restarted.stop().await;
}
