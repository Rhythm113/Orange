/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * A stand-in for a model service on this machine: it gives the replies of a
 * script and keeps every request it got. No test of Orange talks to a real
 * service.
 */

#![allow(dead_code)]

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Got {
    /// `POST /path`
    pub line: String,
    /// Header lines in lower case names, `name: value`.
    pub headers: Vec<String>,
    pub body: String,
}

impl Got {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find_map(|h| h.strip_prefix(name)?.strip_prefix(": "))
    }
}

#[derive(Debug, Clone)]
pub enum Reply {
    Json(u16, String),
    /// Repeats every header of the request inside an error message.
    Echo(u16),
    /// Says nothing for this long.
    Stall(Duration),
    /// Sends the client to another address.
    Redirect(String),
    /// Works out the answer from the request body; stays for all requests.
    Think(fn(&str) -> String),
}

pub struct Server {
    pub address: String,
    got: Arc<Mutex<Vec<Got>>>,
}

impl Server {
    /// Gives the replies in order; after the last one, status 500.
    pub fn start(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self::with_models(replies, "{}")
    }

    /// `models`: the answer to the question of Orange which models there are.
    pub fn with_models(replies: impl IntoIterator<Item = Reply>, models: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let port = listener.local_addr().expect("an address").port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let script: Arc<Mutex<VecDeque<Reply>>> =
            Arc::new(Mutex::new(replies.into_iter().collect()));
        let seen = Arc::clone(&got);
        /* The thread ends with the test program. */
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (seen, script) = (Arc::clone(&seen), Arc::clone(&script));
                std::thread::spawn(move || {
                    let _ = serve(stream, &seen, &script, models);
                });
            }
        });
        Self {
            address: format!("http://127.0.0.1:{port}"),
            got,
        }
    }

    pub fn got(&self) -> Vec<Got> {
        self.got.lock().expect("no test thread panicked").clone()
    }
}

fn serve(
    mut stream: TcpStream,
    seen: &Mutex<Vec<Got>>,
    script: &Mutex<VecDeque<Reply>>,
    models: &str,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut headers = Vec::new();
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let header = header.trim_end();
        let Some((name, value)) = header.split_once(':') else {
            break;
        };
        let (name, value) = (name.to_ascii_lowercase(), value.trim());
        if name == "content-length" {
            length = value.parse().unwrap_or(0);
        }
        headers.push(format!("{name}: {value}"));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let got = Got {
        line: line.trim_end().trim_end_matches(" HTTP/1.1").to_string(),
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    if got.line == "GET /api/tags" {
        write!(
            stream,
            "HTTP/1.1 200 X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{models}",
            models.len()
        )?;
        return stream.flush();
    }
    let echo = got.headers.join(" ").replace('"', "'");
    seen.lock().expect("lock").push(got);
    let next = {
        let mut script = script.lock().expect("lock");
        match script.front() {
            Some(Reply::Think(f)) => Some(Reply::Think(*f)),
            _ => script.pop_front(),
        }
    };
    let question = seen
        .lock()
        .expect("lock")
        .last()
        .map(|g| g.body.clone())
        .unwrap_or_default();
    let (status, more, text) = match next.unwrap_or(Reply::Json(500, "{}".into())) {
        Reply::Json(status, text) => (status, String::new(), text),
        Reply::Echo(status) => {
            let text = format!(
                r#"{{"type":"error","message":"you sent {echo}","error":{{"type":"api_error","message":"you sent {echo}"}}}}"#
            );
            (status, String::new(), text)
        }
        Reply::Stall(time) => {
            std::thread::sleep(time);
            return Ok(());
        }
        Reply::Think(answer) => (200, String::new(), answer(&question)),
        Reply::Redirect(to) => (307, format!("location: {to}\r\n"), String::new()),
    };
    write!(
        stream,
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{more}connection: close\r\n\r\n{text}",
        text.len()
    )?;
    stream.flush()
}
