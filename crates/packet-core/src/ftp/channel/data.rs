//! Single bounded binary transfer between the same two virtual hosts.
use super::{ChannelError, ControlChannel, ControlReport, Link, Responder};
use crate::ftp::{Command, DATA_PORT, Reply};
use crate::tcp;
use netlab_topology::{
    Project,
    ftp::{Config, FileName, MAX_FILE_BYTES},
};

const READ_REQUEST: &[u8] = b"NETLAB FTP READ";
const LIST_REQUEST: &[u8] = b"NETLAB FTP NLST";
const LIST_DATA: &[u8] = b"NETLAB FTP NAMES:";
const WRITE: &[u8] = b"NETLAB FTP WRITE:";
const BINARY: &[u8] = b"NETLAB FTP BINARY:";
const STORED: &[u8] = b"NETLAB FTP RECEIVED";
const STATUS: &[u8] = b"NETLAB FTP STATUS";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataOperation<'a> {
    NameList,
    Download(FileName<'a>),
    Upload { name: FileName<'a>, bytes: &'a [u8] },
}

pub struct TransferReport {
    pub preliminary: ControlReport,
    pub data: Option<tcp::Report>,
    pub final_control: Option<ControlReport>,
    pub outcome: TransferOutcome,
}

pub enum TransferOutcome {
    Incomplete,
    Downloaded(Vec<u8>),
    Listed(Vec<String>),
    /// Staged result from this isolated simulation. The caller may publish
    /// only the intended FTP configuration, never transient network state.
    Uploaded {
        bytes: usize,
        project: Box<Project>,
    },
}

enum DataPlan<'a> {
    NameList,
    Download(&'a [u8]),
    Upload { name: FileName<'a>, bytes: &'a [u8] },
}

impl Link<'_> {
    fn passive(self, data: &[u8], respond: Responder<'_>) -> Result<tcp::Report, ChannelError> {
        tcp::exchange(
            self.project,
            self.hosts,
            Some(tcp::Listener {
                socket: tcp::Socket {
                    host: self.server.port,
                    port: DATA_PORT,
                },
                respond,
            }),
            tcp::Send {
                from: self.client,
                destination: self.server.address,
                port: DATA_PORT,
                data,
            },
        )
        .map_err(ChannelError::Network)
    }
}

impl ControlChannel<'_> {
    /// Transfer one bounded file after a successful TYPE I and EPSV.
    /// No bytes are returned or proposed for publication until both the
    /// passive transaction and the final control status arrive.
    pub fn transfer(
        &mut self,
        operation: DataOperation<'_>,
    ) -> Result<TransferReport, ChannelError> {
        let preliminary = self.command(match operation {
            DataOperation::NameList => Command::NameList,
            DataOperation::Download(name) => Command::Retrieve(name),
            DataOperation::Upload { name, .. } => Command::Store(name),
        })?;
        let mut report = TransferReport {
            preliminary,
            data: None,
            final_control: None,
            outcome: TransferOutcome::Incomplete,
        };
        if report.preliminary.reply != Some(Reply::OpeningData) {
            return Ok(report);
        }

        let link = self.link;
        let config = link
            .project
            .ftp_config(link.server.port.node, false)
            .ok_or(ChannelError::UnexpectedReply)?;
        let plan = match operation {
            DataOperation::NameList => Some(DataPlan::NameList),
            DataOperation::Download(name) => config.files.get(name).map(DataPlan::Download),
            DataOperation::Upload { name, bytes }
                if bytes.len() <= link.project.available_ftp_bytes()
                    && config.files.check_insert(name, bytes.len()).is_ok() =>
            {
                Some(DataPlan::Upload { name, bytes })
            }
            DataOperation::Upload { .. } => None,
        };

        let Some(plan) = plan else {
            report.final_control = Some(self.final_status(Reply::FileUnavailable)?);
            return Ok(report);
        };
        let (data, outcome) = transfer_data(link, plan, config)?;
        let desired = if matches!(outcome, TransferOutcome::Incomplete) {
            Reply::DataUnavailable
        } else {
            Reply::Completed
        };
        report.data = Some(data);
        let final_control = self.final_status(desired)?;
        if final_control.reply == Some(Reply::Completed) {
            report.outcome = outcome;
        }
        report.final_control = Some(final_control);
        Ok(report)
    }

    fn final_status(&mut self, status: Reply) -> Result<ControlReport, ChannelError> {
        if self.session.abort_data() != Reply::DataUnavailable {
            return Err(ChannelError::UnexpectedReply);
        }
        let responder = |data: &[u8]| {
            if data == STATUS {
                status.encode()
            } else {
                Reply::BadOrder.encode()
            }
        };
        let result = self.link.control(STATUS, Some(&responder));
        if !matches!(&result, Ok(report) if report.reply == Some(status)) {
            self.session.handle(Command::Quit);
        }
        result
    }
}

fn transfer_data(
    link: Link<'_>,
    plan: DataPlan<'_>,
    config: &Config,
) -> Result<(tcp::Report, TransferOutcome), ChannelError> {
    const _: () = assert!(BINARY.len() + MAX_FILE_BYTES <= tcp::MAX_PAYLOAD);
    const _: () = assert!(WRITE.len() + MAX_FILE_BYTES <= tcp::MAX_PAYLOAD);
    match plan {
        DataPlan::NameList => {
            const _: () = assert!(
                LIST_DATA.len()
                    + netlab_topology::ftp::MAX_FILES * (netlab_topology::tftp::MAX_NAME_BYTES + 2)
                    <= tcp::MAX_PAYLOAD
            );
            let mut names = Vec::new();
            for (name, _) in config.files.iter() {
                names.extend_from_slice(name.as_str().as_bytes());
                names.extend_from_slice(b"\r\n");
            }
            let responder = |request: &[u8]| {
                if request == LIST_REQUEST {
                    [LIST_DATA, names.as_slice()].concat()
                } else {
                    Vec::new()
                }
            };
            let report = link.passive(LIST_REQUEST, &responder)?;
            let outcome = match &report.outcome {
                tcp::Outcome::Received(frame) => {
                    let bytes = frame
                        .strip_prefix(LIST_DATA)
                        .ok_or(ChannelError::UnexpectedReply)?;
                    let text =
                        std::str::from_utf8(bytes).map_err(|_| ChannelError::UnexpectedReply)?;
                    let mut received = Vec::new();
                    if !text.is_empty() {
                        let lines = text
                            .strip_suffix("\r\n")
                            .ok_or(ChannelError::UnexpectedReply)?;
                        for name in lines.split("\r\n") {
                            if FileName::parse(name).is_none()
                                || received.len() >= netlab_topology::ftp::MAX_FILES
                            {
                                return Err(ChannelError::UnexpectedReply);
                            }
                            received.push(name.to_owned());
                        }
                    }
                    TransferOutcome::Listed(received)
                }
                _ => TransferOutcome::Incomplete,
            };
            Ok((report, outcome))
        }
        DataPlan::Download(expected) => {
            let respond = |data: &[u8]| {
                if data == READ_REQUEST {
                    [BINARY, expected].concat()
                } else {
                    Vec::new()
                }
            };
            let report = link.passive(READ_REQUEST, &respond)?;
            let outcome = match &report.outcome {
                tcp::Outcome::Received(frame) => match frame.strip_prefix(BINARY) {
                    Some(bytes) if bytes == expected => TransferOutcome::Downloaded(bytes.to_vec()),
                    _ => return Err(ChannelError::UnexpectedReply),
                },
                _ => TransferOutcome::Incomplete,
            };
            Ok((report, outcome))
        }
        DataPlan::Upload { name, bytes } => {
            let request = [WRITE, bytes].concat();
            let received = std::cell::RefCell::new(None);
            let respond = |data: &[u8]| {
                if let Some(payload) = data.strip_prefix(WRITE).filter(|payload| *payload == bytes)
                {
                    *received.borrow_mut() = Some(payload.to_vec());
                    STORED.to_vec()
                } else {
                    Vec::new()
                }
            };
            let report = link.passive(&request, &respond)?;
            let outcome = match &report.outcome {
                tcp::Outcome::Received(message) if message == STORED => {
                    let bytes = received.into_inner().ok_or(ChannelError::UnexpectedReply)?;
                    let size = bytes.len();
                    let mut new_config = config.clone();
                    new_config
                        .files
                        .insert(name, bytes)
                        .map_err(|_| ChannelError::UnexpectedReply)?;
                    let mut project = Box::new(link.project.clone());
                    project
                        .set_running_ftp_config(link.server.port.node, Some(new_config))
                        .map_err(|_| ChannelError::UnexpectedReply)?;
                    TransferOutcome::Uploaded {
                        bytes: size,
                        project,
                    }
                }
                tcp::Outcome::Received(_) => return Err(ChannelError::UnexpectedReply),
                _ => TransferOutcome::Incomplete,
            };
            Ok((report, outcome))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ftp::{LabToken, connect};

    fn authenticate(channel: &mut ControlChannel<'_>, role: &str, token: &str) {
        for (command, reply) in [
            (
                Command::User(LabToken::parse(role).unwrap()),
                Reply::NeedPass,
            ),
            (
                Command::Pass(LabToken::parse(token).unwrap()),
                Reply::Authorized,
            ),
            (Command::Binary, Reply::Binary),
            (Command::ExtendedPassive, Reply::Passive(DATA_PORT)),
        ] {
            assert_eq!(channel.command(command).unwrap().reply, Some(reply));
        }
    }

    fn setup() -> (Project, [crate::Host; 2], tcp::Socket) {
        let (mut project, hosts, client) = super::super::tests::routed(true, true);
        let server = hosts[1].port.node;
        let mut config = project.ftp_config(server, false).unwrap().clone();
        config.allow_writer = true;
        config
            .files
            .insert(FileName::parse("lab.bin").unwrap(), vec![0, 0x80, 0xff])
            .unwrap();
        project
            .set_running_ftp_config(server, Some(config))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        (project, hosts, client)
    }

    #[test]
    fn name_list_requires_login_passive_data_and_final_control_reply() {
        let (project, hosts, client) = setup();
        let mut channel = connect(&project, &hosts, client, hosts[1])
            .unwrap()
            .1
            .unwrap();
        let denied = channel.transfer(DataOperation::NameList).unwrap();
        assert_eq!(denied.preliminary.reply, Some(Reply::NotAuthorized));
        assert!(matches!(denied.outcome, TransferOutcome::Incomplete));
        authenticate(&mut channel, "reader", "lab-read");
        let result = channel.transfer(DataOperation::NameList).unwrap();
        assert_eq!(result.preliminary.reply, Some(Reply::OpeningData));
        assert_eq!(result.final_control.unwrap().reply, Some(Reply::Completed));
        assert!(matches!(result.outcome, TransferOutcome::Listed(names) if names == ["lab.bin"]));
        assert!(result.data.unwrap().trace.iter().any(|entry| matches!(
            entry.action, crate::Action::TcpAccepted { header, bytes, .. }
                if header.source == DATA_PORT && bytes > 0
        )));
    }

    #[test]
    fn download_binary_and_upload_empty_use_data_port_and_final_reply() {
        let (project, hosts, client) = setup();
        let server = hosts[1].port.node;
        let mut channel = connect(&project, &hosts, client, hosts[1])
            .unwrap()
            .1
            .unwrap();
        authenticate(&mut channel, "writer", "lab-write");
        let download = channel
            .transfer(DataOperation::Download(FileName::parse("lab.bin").unwrap()))
            .unwrap();
        assert_eq!(download.preliminary.reply, Some(Reply::OpeningData));
        assert_eq!(
            download.final_control.unwrap().reply,
            Some(Reply::Completed)
        );
        assert!(
            matches!(download.outcome, TransferOutcome::Downloaded(bytes) if bytes == [0, 0x80, 0xff])
        );
        assert!(download.data.unwrap().trace.iter().any(|entry| matches!(
            entry.action,
            crate::Action::TcpAccepted { header, .. } if header.destination == DATA_PORT
        )));
        assert_eq!(
            channel.command(Command::ExtendedPassive).unwrap().reply,
            Some(Reply::Passive(DATA_PORT))
        );
        let name = FileName::parse("empty.bin").unwrap();
        let upload = channel
            .transfer(DataOperation::Upload { name, bytes: &[] })
            .unwrap();
        assert_eq!(upload.final_control.unwrap().reply, Some(Reply::Completed));
        let TransferOutcome::Uploaded {
            bytes: 0,
            project: changed,
        } = upload.outcome
        else {
            panic!("no staged result")
        };
        assert_eq!(
            changed.ftp_config(server, false).unwrap().files.get(name),
            Some([].as_slice())
        );
        assert!(
            changed
                .ftp_config(server, true)
                .unwrap()
                .files
                .get(name)
                .is_none()
        );
        assert!(
            project
                .ftp_config(server, false)
                .unwrap()
                .files
                .get(name)
                .is_none()
        );
    }

    #[test]
    fn defensive_filter_blocks_only_passive_data_and_recovery_preserves_binary_bytes() {
        use netlab_topology::{
            Profile,
            acl::{Address, Config, Direction, Kind, List, Port, Protocol, Rule, Verdict},
        };

        let (mut project, hosts, client) = setup();
        let server = hosts[1].port.node;
        let transit = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Router)
            .unwrap()
            .0;
        let mut rules = List::new(Kind::Extended);
        let deny = Rule {
            verdict: Verdict::Deny,
            protocol: Protocol::Tcp,
            source: Address::host(hosts[0].address),
            destination: Address::host(hosts[1].address),
            source_port: Port::Any,
            destination_port: Port::Eq(DATA_PORT),
        };
        rules.append(deny).unwrap();
        rules
            .append(Rule {
                verdict: Verdict::Permit,
                protocol: Protocol::Ip,
                source: Address::ANY,
                destination: Address::ANY,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        let mut filter = Config::default();
        filter.set_list("LAB-FTP".to_owned(), rules).unwrap();
        filter.assign(0, Direction::In, Some("LAB-FTP")).unwrap();
        project.set_running_acl(transit, filter).unwrap();
        let name = FileName::parse("circuit.bin").unwrap();
        let bytes = [0, 0xff, 0x80, b'\n'];
        let request = DataOperation::Upload {
            name,
            bytes: &bytes,
        };

        {
            let (greeting, channel) = connect(&project, &hosts, client, hosts[1]).unwrap();
            assert_eq!(greeting.reply, Some(Reply::Ready));
            let mut channel = channel.unwrap();
            authenticate(&mut channel, "writer", "lab-write");
            let blocked = channel.transfer(request).unwrap();
            assert_eq!(blocked.preliminary.reply, Some(Reply::OpeningData));
            assert_eq!(
                blocked.final_control.unwrap().reply,
                Some(Reply::DataUnavailable)
            );
            assert!(matches!(blocked.outcome, TransferOutcome::Incomplete));
            assert!(blocked.data.unwrap().trace.iter().any(|entry| matches!(
                entry.action,
                crate::Action::Dropped {
                    reason: crate::Drop::AclDenied {
                        direction: Direction::In,
                        rule: Some(1)
                    },
                    ..
                }
            )));
            assert_eq!(
                channel.transfer(request).unwrap().preliminary.reply,
                Some(Reply::BadOrder)
            );
        }
        assert!(
            project
                .ftp_config(server, false)
                .unwrap()
                .files
                .get(name)
                .is_none()
        );
        project.set_running_acl(transit, Config::default()).unwrap();
        let updated = {
            let mut channel = connect(&project, &hosts, client, hosts[1])
                .unwrap()
                .1
                .unwrap();
            authenticate(&mut channel, "writer", "lab-write");
            let result = channel.transfer(request).unwrap();
            assert_eq!(result.final_control.unwrap().reply, Some(Reply::Completed));
            let TransferOutcome::Uploaded {
                bytes: count,
                project,
            } = result.outcome
            else {
                panic!("upload did not propose a new project");
            };
            assert_eq!(count, bytes.len());
            project
        };
        assert!(
            updated
                .ftp_config(server, true)
                .unwrap()
                .files
                .get(name)
                .is_none()
        );
        let mut channel = connect(&updated, &hosts, client, hosts[1])
            .unwrap()
            .1
            .unwrap();
        authenticate(&mut channel, "reader", "lab-read");
        let downloaded = channel.transfer(DataOperation::Download(name)).unwrap();
        assert_eq!(
            downloaded.final_control.unwrap().reply,
            Some(Reply::Completed)
        );
        assert!(matches!(downloaded.outcome, TransferOutcome::Downloaded(data) if data == bytes));
    }

    #[test]
    fn unavailable_files_and_reader_writes_do_not_run_the_passive_transaction() {
        let (project, hosts, client) = setup();
        let mut channel = connect(&project, &hosts, client, hosts[1])
            .unwrap()
            .1
            .unwrap();
        authenticate(&mut channel, "reader", "lab-read");
        let existing = FileName::parse("lab.bin").unwrap();
        let missing = FileName::parse("missing.bin").unwrap();
        let denied = channel
            .transfer(DataOperation::Upload {
                name: missing,
                bytes: &[42],
            })
            .unwrap();
        assert_eq!(denied.preliminary.reply, Some(Reply::FileUnavailable));
        assert!(denied.data.is_none() && denied.final_control.is_none());
        authenticate(&mut channel, "writer", "lab-write");
        for operation in [
            DataOperation::Upload {
                name: existing,
                bytes: &[42],
            },
            DataOperation::Download(missing),
            DataOperation::Upload {
                name: missing,
                bytes: &[0; MAX_FILE_BYTES + 1],
            },
        ] {
            let rejected = channel.transfer(operation).unwrap();
            assert!(rejected.data.is_none());
            assert_eq!(
                rejected.final_control.unwrap().reply,
                Some(Reply::FileUnavailable)
            );
            assert!(matches!(rejected.outcome, TransferOutcome::Incomplete));
            let repeat = channel.transfer(operation).unwrap();
            assert_eq!(repeat.preliminary.reply, Some(Reply::BadOrder));
            assert!(repeat.data.is_none());
            assert_eq!(
                channel.command(Command::ExtendedPassive).unwrap().reply,
                Some(Reply::Passive(DATA_PORT))
            );
        }
    }
}
