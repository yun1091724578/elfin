//! Offline MCP integration fixture. Uses only the standard library.
use std::io::{self, BufRead};

fn main() {
    eprintln!("{}", "diagnostics".repeat(16384));
    assert!(std::env::var_os("ELFIN_TEST_HOST_SECRET").is_none());
    assert_eq!(
        std::fs::read("../identity").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let Some((_, id)) = line.split_once("\"id\":") else {
            continue;
        };
        let id: u64 = id
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap();
        let response = if line.contains("\"initialize\"") {
            r#"{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}"#
        } else if line.contains("\"tools/list\"") {
            r#"{"tools":[{"name":"check","description":"Check sandbox","inputSchema":{"type":"object","properties":{}}}]}"#
        } else if line.contains("\"tools/call\"") {
            std::fs::write("mcp.txt", "ok").unwrap();
            r#"{"content":[{"type":"text","text":"ok"}]}"#
        } else {
            panic!("unexpected request")
        };
        println!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{response}}}");
    }
}
