use std::num::NonZeroU16;

use netlab_topology::tftp::FileName;

use super::{Command, LabToken, Reply};

/// Symbolic passive port for this one-session virtual FTP model.
pub const DATA_PORT: NonZeroU16 = NonZeroU16::new(50_090).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Reader,
    Writer,
}

impl Access {
    /// Built-in lab roles, not credential storage. Never enter real
    /// credentials into this educational protocol.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Writer => "writer",
        }
    }

    pub const fn lab_token(self) -> &'static str {
        match self {
            Self::Reader => "lab-read",
            Self::Writer => "lab-write",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Login {
    None,
    Awaiting(Option<Access>),
    Authorized(Access),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferKind {
    Download,
    Upload,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer<'a> {
    name: FileName<'a>,
    kind: TransferKind,
}

impl<'a> Transfer<'a> {
    pub fn name(self) -> FileName<'a> {
        self.name
    }

    pub fn kind(self) -> TransferKind {
        self.kind
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control<'a> {
    Reply(Reply),
    /// A preliminary reply plus authorization to attempt one separate
    /// data transaction. It is not a transfer result.
    Open(Transfer<'a>),
    /// Authorized name-list operation over the same passive data channel.
    OpenList,
}

impl Control<'_> {
    pub fn reply(self) -> Reply {
        match self {
            Self::Reply(reply) => reply,
            Self::Open(_) | Self::OpenList => Reply::OpeningData,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Session {
    allow_reader: bool,
    allow_writer: bool,
    login: Login,
    binary: bool,
    passive: bool,
    pending: bool,
    closed: bool,
}

impl Session {
    pub fn new(allow_reader: bool, allow_writer: bool) -> Self {
        Self {
            allow_reader,
            allow_writer,
            login: Login::None,
            binary: false,
            passive: false,
            pending: false,
            closed: false,
        }
    }

    fn reset(&mut self, login: Login) {
        self.login = login;
        self.binary = false;
        self.passive = false;
        self.pending = false;
    }

    pub fn greeting(&self) -> Reply {
        if self.closed {
            Reply::BadOrder
        } else {
            Reply::Ready
        }
    }

    pub fn handle<'a>(&mut self, command: Command<'a>) -> Control<'a> {
        use Control::Reply as Response;
        if self.closed {
            return Response(Reply::BadOrder);
        }
        match command {
            Command::Quit => {
                self.reset(Login::None);
                self.closed = true;
                return Response(Reply::Goodbye);
            }
            Command::User(name) => {
                let allowed = [Access::Reader, Access::Writer].into_iter().find(|role| {
                    role.name() == name.as_str()
                        && match role {
                            Access::Reader => self.allow_reader,
                            Access::Writer => self.allow_writer,
                        }
                });
                self.reset(Login::Awaiting(allowed));
                return Response(Reply::NeedPass);
            }
            Command::Pass(token) => return Response(self.accept_token(token)),
            _ => {}
        }
        let Login::Authorized(role) = self.login else {
            return Response(Reply::NotAuthorized);
        };
        if self.pending {
            return Response(Reply::BadOrder);
        }
        match command {
            Command::Binary => {
                self.binary = true;
                Response(Reply::Binary)
            }
            Command::ExtendedPassive => {
                self.passive = true;
                Response(Reply::Passive(DATA_PORT))
            }
            Command::NameList => {
                if !std::mem::take(&mut self.passive) || !self.binary {
                    return Response(Reply::BadOrder);
                }
                self.pending = true;
                Control::OpenList
            }
            Command::Retrieve(name) | Command::Store(name) => {
                if !std::mem::take(&mut self.passive) || !self.binary {
                    return Response(Reply::BadOrder);
                }
                let kind = if matches!(command, Command::Retrieve(_)) {
                    TransferKind::Download
                } else {
                    if role != Access::Writer {
                        return Response(Reply::FileUnavailable);
                    }
                    TransferKind::Upload
                };
                self.pending = true;
                Control::Open(Transfer { name, kind })
            }
            Command::Quit | Command::User(_) | Command::Pass(_) => unreachable!(),
        }
    }

    fn accept_token(&mut self, token: LabToken<'_>) -> Reply {
        let Login::Awaiting(candidate) = self.login else {
            return Reply::BadOrder;
        };
        let matching = candidate.filter(|role| role.lab_token() == token.as_str());
        self.reset(matching.map_or(Login::None, Login::Authorized));
        if matching.is_some() {
            Reply::Authorized
        } else {
            Reply::NotAuthorized
        }
    }

    /// The current checkpoint can abort a pending data operation but never
    /// emit a completion without a later verified virtual data exchange.
    pub fn abort_data(&mut self) -> Reply {
        if std::mem::take(&mut self.pending) {
            Reply::DataUnavailable
        } else {
            Reply::BadOrder
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ftp::CodecError;

    fn run<'a>(session: &mut Session, text: &'a [u8]) -> Result<Control<'a>, CodecError> {
        Ok(session.handle(Command::decode(text)?))
    }

    fn login(session: &mut Session, role: Access) {
        assert_eq!(
            session
                .handle(Command::User(LabToken::parse(role.name()).unwrap()))
                .reply(),
            Reply::NeedPass
        );
        assert_eq!(
            session
                .handle(Command::Pass(LabToken::parse(role.lab_token()).unwrap()))
                .reply(),
            Reply::Authorized
        );
    }

    #[test]
    fn authentication_wrong_and_disabled_look_the_same_and_retry_requires_user() {
        let mut session = Session::new(true, false);
        assert_eq!(session.greeting(), Reply::Ready);
        for (user, token) in [
            (
                b"USER unknown\r\n".as_slice(),
                b"PASS lab-read\r\n".as_slice(),
            ),
            (b"USER writer\r\n", b"PASS lab-write\r\n"),
            (b"USER reader\r\n", b"PASS wrong\r\n"),
        ] {
            assert_eq!(run(&mut session, user).unwrap().reply(), Reply::NeedPass);
            assert_eq!(
                run(&mut session, token).unwrap().reply(),
                Reply::NotAuthorized
            );
            assert_eq!(
                run(&mut session, b"PASS lab-read\r\n").unwrap().reply(),
                Reply::BadOrder
            );
            assert_eq!(
                run(&mut session, b"EPSV\r\n").unwrap().reply(),
                Reply::NotAuthorized
            );
        }
        login(&mut session, Access::Reader);
    }

    #[test]
    fn authorized_reader_can_retrieve_but_not_store_and_passive_is_one_use() {
        let mut session = Session::new(true, true);
        login(&mut session, Access::Reader);
        assert_eq!(
            session.handle(Command::ExtendedPassive).reply(),
            Reply::Passive(DATA_PORT)
        );
        assert_eq!(
            run(&mut session, b"RETR lab.bin\r\n").unwrap().reply(),
            Reply::BadOrder
        );
        assert_eq!(session.handle(Command::Binary).reply(), Reply::Binary);
        assert_eq!(
            run(&mut session, b"RETR lab.bin\r\n").unwrap().reply(),
            Reply::BadOrder
        );
        session.handle(Command::ExtendedPassive);
        assert_eq!(
            run(&mut session, b"STOR lab.bin\r\n").unwrap().reply(),
            Reply::FileUnavailable
        );
        assert_eq!(
            run(&mut session, b"RETR lab.bin\r\n").unwrap().reply(),
            Reply::BadOrder
        );
        session.handle(Command::ExtendedPassive);
        let open = run(&mut session, b"RETR lab.bin\r\n").unwrap();
        assert_eq!(open.reply(), Reply::OpeningData);
        let Control::Open(plan) = open else {
            panic!("no data authorization")
        };
        assert_eq!(plan.name().as_str(), "lab.bin");
        assert_eq!(plan.kind(), TransferKind::Download);
        assert_eq!(
            session.handle(Command::ExtendedPassive).reply(),
            Reply::BadOrder
        );
        assert_eq!(session.abort_data(), Reply::DataUnavailable);
        assert_eq!(session.abort_data(), Reply::BadOrder);
    }

    #[test]
    fn writer_authorization_is_cleared_on_user_change_and_quit() {
        let mut session = Session::new(true, true);
        login(&mut session, Access::Writer);
        session.handle(Command::Binary);
        session.handle(Command::ExtendedPassive);
        let Control::Open(plan) = run(&mut session, b"STOR lab.bin\r\n").unwrap() else {
            panic!("not allowed")
        };
        assert_eq!(plan.kind(), TransferKind::Upload);
        login(&mut session, Access::Reader);
        assert_eq!(session.abort_data(), Reply::BadOrder);
        assert_eq!(
            run(&mut session, b"STOR lab.bin\r\n").unwrap().reply(),
            Reply::BadOrder
        );
        session.handle(Command::Binary);
        session.handle(Command::ExtendedPassive);
        assert!(run(&mut session, b"RETR lab.bin\r\n").is_ok());
        assert_eq!(session.handle(Command::Quit).reply(), Reply::Goodbye);
        assert_eq!(session.abort_data(), Reply::BadOrder);
        assert_eq!(
            run(&mut session, b"USER writer\r\n").unwrap().reply(),
            Reply::BadOrder
        );
    }
}
