//! Sending mails over SMTP (feature `mail-smtp`).
//!
//! ```no_run
//! # async fn f(mail: axum_tools::mail::Mail, pdf: Vec<u8>) -> Result<(), axum_tools::mail::smtp::SendError> {
//! use axum_tools::mail::smtp::{Attachment, Letter, Mailer, SmtpConfig, Tls};
//!
//! let mailer = Mailer::new(
//!     SmtpConfig::new("smtp.example.com", "Example <info@example.com>").tls(Tls::StartTls).login("user", "secret"),
//! )?;
//! let letter = Letter::new(mail).to("anna@example.com").attach(Attachment::pdf("invoice.pdf", pdf));
//! mailer.send(&letter).await?;                  // right away
//!
//! let ready = mailer.prepare(&letter)?;         // or through your own queue: store `ready` (serde) ...
//! if let Err(e) = mailer.deliver(&ready).await {
//!     if e.is_temporary() { /* ... and try exactly this mail again later */ }
//! }
//! # Ok(()) }
//! ```
//!
//! - A connection is encrypted, with a valid certificate, or nothing is sent: [`Tls::StartTls`] never falls back to
//!   plain text. [`Tls::None`] is for a mail server on the same machine and refuses to send a password to another one.
//! - Addresses and the subject cannot add extra headers.
//! - [`Prepared`] keeps the same `Message-ID` on every attempt: if a failure makes a mail arrive twice, that can be recognized.
//! - You arrange SPF, DKIM and DMARC at the mail server and in the DNS of the sender domain; without them mail often ends up as spam.

use std::{fmt, time::Duration};

use lettre::{
    address::Envelope,
    message::{header::ContentType, Attachment as Part, Mailbox, MultiPart, SinglePart},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls as Wire, TlsParameters},
        extension::ClientId,
    },
    Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};

use crate::mail::Mail;

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// Error in the settings.
    #[error("mail settings: {0}")]
    Config(String),
    #[error("not an e-mail address: {0}")]
    Address(String),
    #[error("a mail needs a recipient")]
    NoRecipient,
    #[error("mail message: {0}")]
    Message(String),
    /// The server refuses, or cannot be reached. With the cause.
    #[error("{text}")]
    Smtp { text: String, temporary: bool },
}

impl SendError {
    /// Trying again later makes sense: the server cannot be reached or says "not now" itself (4xx).
    pub fn is_temporary(&self) -> bool {
        matches!(self, Self::Smtp { temporary: true, .. })
    }
}

impl From<lettre::transport::smtp::Error> for SendError {
    fn from(e: lettre::transport::smtp::Error) -> Self {
        let mut text = e.to_string();
        let mut below = std::error::Error::source(&e);
        while let Some(e) = below {
            let more = e.to_string();
            if !text.contains(&more) {
                text.push_str(&format!(": {more}"));
            }
            below = e.source();
        }
        // `is_client`: the server cannot do what we ask (no STARTTLS, no known login method); that does not change by itself.
        Self::Smtp { text, temporary: !e.is_permanent() && !e.is_client() }
    }
}

/// How the connection to the mail server is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    /// Mandatory switch to TLS after connecting (port 587).
    #[default]
    StartTls,
    /// TLS from the start (port 465).
    Tls,
    /// Not encrypted (port 25), only for a server on this machine.
    None,
}

impl Tls {
    pub fn default_port(self) -> u16 {
        match self {
            Self::StartTls => 587,
            Self::Tls => 465,
            Self::None => 25,
        }
    }
}

impl std::str::FromStr for Tls {
    type Err = SendError;

    /// `starttls`, `tls` or `none`, as in a settings file.
    fn from_str(s: &str) -> Result<Self, SendError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "starttls" => Ok(Self::StartTls),
            "tls" => Ok(Self::Tls),
            "none" => Ok(Self::None),
            _ => Err(SendError::Config(format!("`{s}` is not one of starttls, tls, none"))),
        }
    }
}

#[derive(Clone)]
pub struct SmtpConfig {
    host: String,
    from: String,
    port: Option<u16>,
    tls: Tls,
    login: Option<(String, String)>,
    reply_to: Option<String>,
    hello: Option<String>,
    timeout: Duration,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("user", &self.login.as_ref().map(|l| &l.0))
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

impl SmtpConfig {
    /// `from`: `info@example.com` or `Example <info@example.com>`.
    pub fn new(host: impl Into<String>, from: impl Into<String>) -> Self {
        Self { host: host.into(), from: from.into(), port: None, tls: Tls::default(), login: None, reply_to: None, hello: None, timeout: Duration::from_secs(30) }
    }

    /// From one setting (`SMTP_URL`): `smtps://user:password@host` (TLS, port 465), `smtp://user:password@host?tls=required`
    /// (STARTTLS, port 587), or `smtp://localhost` for a mail server on this machine. In a password a `#` is written as `%23`,
    /// an `@` as `%40` and a `%` as `%25`. An error does not repeat the address: the password is in it.
    pub fn from_url(url: &str, from: impl Into<String>) -> Result<Self, SendError> {
        let error = |text: &str| SendError::Config(text.into());
        let wrong = || error("the mail server must be like smtps://user:password@host");
        let u = url::Url::parse(url).map_err(|_| wrong())?;
        let host = u.host_str().filter(|h| !h.is_empty()).ok_or_else(wrong)?;
        if u.fragment().is_some() {
            return Err(error("write a # in the password of the mail server as %23"));
        }
        let mut starttls = false;
        for (key, value) in u.query_pairs() {
            match (&*key, &*value) {
                ("tls", "required") => starttls = true,
                _ => return Err(error("after the address of the mail server only ?tls=required is possible")),
            }
        }
        let tls = match u.scheme() {
            "smtps" => Tls::Tls,
            "smtp" if starttls => Tls::StartTls,
            "smtp" => Tls::None,
            _ => return Err(wrong()),
        };
        let mut config = Self::new(host.trim_matches(['[', ']']), from).tls(tls);
        config.port = u.port();
        if let Some(password) = u.password() {
            let decode = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8().map(String::from).map_err(|_| wrong());
            config = config.login(decode(u.username())?, decode(password)?);
        }
        Ok(config)
    }

    pub fn tls(mut self, tls: Tls) -> Self {
        self.tls = tls;
        self
    }

    /// Defaults to the port that goes with [`Tls`].
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn login(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.login = Some((user.into(), password.into()));
        self
    }

    /// `host:port`, to show in a status page or the log.
    pub fn server(&self) -> String {
        format!("{}:{}", self.host, self.port.unwrap_or(self.tls.default_port()))
    }

    /// Where replies go, if not to the sender. Can be changed per mail with [`Letter::reply_to`].
    pub fn reply_to(mut self, address: impl Into<String>) -> Self {
        self.reply_to = Some(address.into());
        self
    }

    /// The name this machine introduces itself with (EHLO); the host name by default.
    pub fn hello_name(mut self, name: impl Into<String>) -> Self {
        self.hello = Some(name.into());
        self
    }

    /// How long to wait for the server at each step (default 30 seconds).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// An attachment.
#[derive(Clone, Debug)]
pub struct Attachment {
    name: String,
    mime: String,
    bytes: Vec<u8>,
}

impl Attachment {
    pub fn new(name: impl Into<String>, mime: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), mime: mime.into(), bytes: bytes.into() }
    }

    pub fn pdf(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self::new(name, "application/pdf", bytes)
    }
}

/// A mail with its recipients and attachments.
#[derive(Clone, Debug)]
pub struct Letter {
    mail: Mail,
    to: Vec<String>,
    bcc: Vec<String>,
    reply_to: Option<String>,
    attachments: Vec<Attachment>,
}

impl Letter {
    pub fn new(mail: Mail) -> Self {
        Self { mail, to: Vec::new(), bcc: Vec::new(), reply_to: None, attachments: Vec::new() }
    }

    /// `anna@example.com` or `Anna <anna@example.com>`. Several recipients see each other's address.
    pub fn to(mut self, address: impl Into<String>) -> Self {
        self.to.push(address.into());
        self
    }

    /// A recipient the others do not see.
    pub fn bcc(mut self, address: impl Into<String>) -> Self {
        self.bcc.push(address.into());
        self
    }

    pub fn reply_to(mut self, address: impl Into<String>) -> Self {
        self.reply_to = Some(address.into());
        self
    }

    pub fn subject(&self) -> &str {
        &self.mail.subject
    }

    pub fn attach(mut self, attachment: Attachment) -> Self {
        self.attachments.push(attachment);
        self
    }
}

/// A composed message with its recipients: ready to send, now or later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prepared {
    pub from: String,
    pub to: Vec<String>,
    /// The whole message (headers, text, attachments). Always ASCII, so it can also be stored in a text column.
    pub message: String,
}

fn mailbox(s: &str) -> Result<Mailbox, SendError> {
    // lettre encodes names itself; a newline never belongs in one.
    if s.chars().any(char::is_control) {
        return Err(SendError::Address(s.escape_debug().to_string()));
    }
    s.trim().parse().map_err(|_| SendError::Address(s.to_owned()))
}

fn address(s: &str) -> Result<Address, SendError> {
    s.parse().map_err(|_| SendError::Address(s.to_owned()))
}

/// Is this an address a mail can go to (`a@b.com` or `Name <a@b.com>`)?
pub fn valid_address(s: &str) -> bool {
    mailbox(s).is_ok()
}

fn message_error(e: impl fmt::Display) -> SendError {
    SendError::Message(e.to_string())
}

fn content_type(mime: &str) -> Result<ContentType, SendError> {
    ContentType::parse(mime).map_err(|_| SendError::Message(format!("`{mime}` is not a content type")))
}

/// Cheap to clone; put it in your app state. Connections are reused.
#[derive(Clone)]
pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    reply_to: Option<Mailbox>,
}

impl fmt::Debug for Mailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mailer").field("from", &self.from.to_string()).finish_non_exhaustive()
    }
}

impl Mailer {
    /// Checks the settings; does not connect yet (see [`Self::check`]). Must run inside a Tokio runtime: the connections
    /// are cleaned up in the background.
    pub fn new(c: SmtpConfig) -> Result<Self, SendError> {
        // (lettre would panic here)
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(SendError::Config("a mailer is made inside a Tokio runtime".into()));
        }
        let (from, reply_to) = (mailbox(&c.from)?, c.reply_to.as_deref().map(mailbox).transpose()?);
        let host = c.host.trim();
        if host.is_empty() {
            return Err(SendError::Config("the host of the mail server is missing".into()));
        }
        let parameters = || TlsParameters::new(host.to_owned()).map_err(|e| SendError::Config(e.to_string()));
        let local = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        let tls = match c.tls {
            Tls::StartTls => Wire::Required(parameters()?),
            Tls::Tls => Wire::Wrapper(parameters()?),
            Tls::None if c.login.is_some() && !local => {
                return Err(SendError::Config("a password is never sent without encryption: use starttls or tls".into()));
            }
            Tls::None => Wire::None,
        };
        let mut b = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).port(c.port.unwrap_or(c.tls.default_port())).tls(tls).timeout(Some(c.timeout));
        if let Some((user, password)) = c.login {
            b = b.credentials(Credentials::new(user, password));
        }
        if let Some(name) = c.hello {
            b = b.hello_name(ClientId::Domain(name));
        }
        Ok(Self { transport: b.build(), from, reply_to })
    }

    /// Connects and logs in, without sending anything.
    pub async fn check(&self) -> Result<(), SendError> {
        match self.transport.test_connection().await? {
            true => Ok(()),
            false => Err(SendError::Smtp { text: "the mail server does not answer".into(), temporary: true }),
        }
    }

    /// Composes the message. An error here (a wrong address, for example) does not go away by trying later.
    pub fn prepare(&self, l: &Letter) -> Result<Prepared, SendError> {
        let to = l.to.iter().map(|a| mailbox(a)).collect::<Result<Vec<_>, _>>()?;
        let bcc = l.bcc.iter().map(|a| mailbox(a)).collect::<Result<Vec<_>, _>>()?;
        if to.is_empty() && bcc.is_empty() {
            return Err(SendError::NoRecipient);
        }
        let all: Vec<Address> = to.iter().chain(&bcc).map(|m| m.email.clone()).collect();
        let envelope = Envelope::new(Some(self.from.email.clone()), all.clone()).map_err(message_error)?;

        let m = &l.mail;
        let subject = m.subject.split(char::is_control).collect::<Vec<_>>().join(" ");
        let domain = self.from.email.domain();
        let mut b = Message::builder().envelope(envelope).from(self.from.clone()).subject(subject).date_now().message_id(Some(format!("<{}@{domain}>", unique())));
        for t in to {
            b = b.to(t);
        }
        if let Some(r) = l.reply_to.as_deref().map(mailbox).transpose()?.or_else(|| self.reply_to.clone()) {
            b = b.reply_to(r);
        }

        // mixed( alternative( text, related( html, images ) ), attachments )
        let text = SinglePart::plain(m.text.clone());
        let body = match &m.html {
            None => None,
            Some(html) => {
                let html = SinglePart::html(html.clone());
                let both = MultiPart::alternative().singlepart(text.clone());
                Some(if m.images.is_empty() {
                    both.singlepart(html)
                } else {
                    let mut related = MultiPart::related().singlepart(html);
                    for i in &m.images {
                        related = related.singlepart(Part::new_inline(i.cid.clone()).body(i.bytes.to_vec(), content_type(i.mime)?));
                    }
                    both.multipart(related)
                })
            }
        };
        let message = if l.attachments.is_empty() {
            match body {
                Some(b2) => b.multipart(b2),
                None => b.singlepart(text),
            }
        } else {
            let mixed = MultiPart::mixed();
            let mut mixed = match body {
                Some(b2) => mixed.multipart(b2),
                None => mixed.singlepart(text),
            };
            for a in &l.attachments {
                mixed = mixed.singlepart(Part::new(a.name.clone()).body(a.bytes.clone(), content_type(&a.mime)?));
            }
            b.multipart(mixed)
        }
        .map_err(message_error)?;
        let message = String::from_utf8(message.formatted()).map_err(message_error)?;
        Ok(Prepared { from: self.from.email.to_string(), to: all.iter().map(ToString::to_string).collect(), message })
    }

    /// Sends a composed message: to all recipients, or to nobody.
    pub async fn deliver(&self, p: &Prepared) -> Result<(), SendError> {
        let to = p.to.iter().map(|a| address(a)).collect::<Result<Vec<_>, _>>()?;
        let envelope = Envelope::new(Some(address(&p.from)?), to).map_err(message_error)?;
        self.transport.send_raw(&envelope, p.message.as_bytes()).await?;
        Ok(())
    }

    /// [`Self::deliver`], and after a temporary failure once more after each delay. For a mail that does not belong in a queue,
    /// such as a secret link. Run this in a task of its own.
    pub async fn deliver_patiently(&self, p: &Prepared, waits: &[Duration]) -> Result<(), SendError> {
        for wait in waits {
            match self.deliver(p).await {
                Err(e) if e.is_temporary() => tokio::time::sleep(*wait).await,
                r => return r,
            }
        }
        self.deliver(p).await
    }

    pub async fn send(&self, l: &Letter) -> Result<(), SendError> {
        self.deliver(&self.prepare(l)?).await
    }
}

/// Unique, not secret: for the `Message-ID`.
fn unique() -> String {
    use std::{
        hash::{BuildHasher, RandomState},
        sync::atomic::{AtomicU64, Ordering},
        time::SystemTime,
    };
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
    // Every `RandomState` has its own random keys from the system.
    format!("{t:x}.{:016x}", RandomState::new().hash_one((n, t)))
}
