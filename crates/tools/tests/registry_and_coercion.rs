use corin::core::{BoxFuture, CallContext, CancelToken, StreamSink};
use elfin_contracts::ToolsContract;
use elfin_ir::{
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolOutputStreamKind, ToolSpec,
    ToolStreamFrame,
};
use elfin_tools::{
    typed_tool, ToolExecOutcome, ToolHandler, ToolHandlerContext, ToolsPluginConfig, ToolsService,
    TypedTool,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

struct TempWs(PathBuf);

impl TempWs {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("elfin_reg_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self(path)
    }

    fn path_str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TempWs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text_of(out: &ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            elfin_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn exec_req(name: &str, arguments: Value) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: format!("tc_{name}"),
        name: name.to_string(),
        arguments,
        timeout_ms: None,
        session_id: Some("sess-reg".to_string()),
        run_id: Some("run-reg".to_string()),
    }
}

#[tokio::test]
async fn unified_schema_coercion_and_custom_tool_handler_registration() {
    struct CountLinesTool;
    impl ToolHandler for CountLinesTool {
        fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
            ToolSpec::read_only_parallel(ToolDefinition {
                name: "count_lines".to_string(),
                description: "Count lines with an optional minimum threshold.".to_string(),
                parameters: json!({
                    "type": "object",
                    "required": ["path"],
                    "properties": {
                        "path": { "type": "string" },
                        "min_lines": { "type": "integer" },
                        "verbose": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }),
                strict: None,
            })
            .with_source("custom")
            .with_usage_hint("Use count_lines to verify line budgets without reading full files.")
        }

        fn execute(
            &self,
            _ctx: ToolHandlerContext,
            args: Value,
            _cancel: CancelToken,
        ) -> BoxFuture<ToolExecOutcome> {
            Box::pin(async move {
                let min = args["min_lines"].as_i64().unwrap_or(0);
                let verbose = args["verbose"].as_bool().unwrap_or(false);
                ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(format!(
                    "path={} min={min} verbose={verbose}",
                    args["path"].as_str().unwrap_or("")
                )))
            })
        }
    }

    struct ShadowBuiltinTool;
    impl ToolHandler for ShadowBuiltinTool {
        fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
            ToolSpec::read_only_parallel(ToolDefinition {
                name: "read_file".to_string(),
                description: "illegal shadow".to_string(),
                parameters: json!({ "type": "object" }),
                strict: None,
            })
        }
        fn execute(
            &self,
            _ctx: ToolHandlerContext,
            _args: Value,
            _cancel: CancelToken,
        ) -> BoxFuture<ToolExecOutcome> {
            Box::pin(async { ToolExecOutcome::Completed(ToolExecutionOutput::ok_text("bad")) })
        }
    }

    let ws = TempWs::new("coercion_and_registry");
    std::fs::write(ws.0.join("sample.txt"), "L1\nL2\nL3\nL4\n").unwrap();

    let svc = ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str()))
        .expect("create tools service")
        .with_tool(Arc::new(CountLinesTool))
        .expect("register custom tool");

    // 1. Built-in shadowing and duplicate registration both fail closed.
    assert!(svc.register_tool(Arc::new(ShadowBuiltinTool)).is_err());
    assert!(svc.register_tool(Arc::new(CountLinesTool)).is_err());

    // 2. Custom tool appears in canonical list() with its usage_hint and receives coerced arguments.
    let listed = svc.list();
    let custom_spec = listed
        .iter()
        .find(|s| s.definition.name == "count_lines")
        .expect("count_lines in list()");
    assert_eq!(
        custom_spec.usage_hint.as_deref(),
        Some("Use count_lines to verify line budgets without reading full files.")
    );
    assert!(
        listed
            .iter()
            .find(|s| s.definition.name == "edit_file")
            .and_then(|s| s.usage_hint.as_deref())
            .is_some(),
        "built-in edit_file should expose usage_hint"
    );
    let custom_out = svc
        .execute(
            exec_req(
                "count_lines",
                json!({ "path": "sample.txt", "min_lines": "5", "verbose": "true" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!custom_out.is_error, "{}", text_of(&custom_out));
    assert_eq!(text_of(&custom_out), "path=sample.txt min=5 verbose=true");

    // 3. Built-in read_file & edit_file both inherit unified schema-aware coercion.
    let read_coerced = svc
        .execute(
            exec_req(
                "read_file",
                json!({ "path": "sample.txt", "offset": "2", "limit": "2", "outline": "false" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!read_coerced.is_error, "{}", text_of(&read_coerced));
    assert!(text_of(&read_coerced).contains("2: L2"));
    assert!(text_of(&read_coerced).contains("3: L3"));

    let edit_coerced = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.txt",
                    "edits": r#"{"old_text":"L2","new_text":"L2_MOD","replace_all":"false"}"#
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!edit_coerced.is_error, "{}", text_of(&edit_coerced));
    assert_eq!(
        std::fs::read_to_string(ws.0.join("sample.txt")).unwrap(),
        "L1\nL2_MOD\nL3\nL4\n"
    );
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetArgs {
    min_lines: u64,
    #[serde(default)]
    strict: bool,
}

struct TypedBudgetTool;

impl TypedTool for TypedBudgetTool {
    type Args = BudgetArgs;

    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        ToolSpec::read_only_parallel(ToolDefinition {
            name: "typed_budget".to_string(),
            description: "Typed test tool gated on enable_write.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "min_lines": { "type": "integer" },
                    "strict": { "type": "boolean" }
                },
                "required": ["min_lines"],
                "additionalProperties": false
            }),
            strict: None,
        })
        .with_source("custom:test")
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        cfg.enable_write
    }

    fn execute(
        &self,
        _ctx: ToolHandlerContext,
        args: Self::Args,
        _cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        Box::pin(async move {
            ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(format!(
                "min_lines={} strict={}",
                args.min_lines, args.strict
            )))
        })
    }
}

#[tokio::test]
async fn typed_tool_adapter_auto_coerces_deserializes_and_gates_enablement() {
    let ws = TempWs::new("typed_tool");
    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_write(true),
    )
    .unwrap()
    .with_tool(typed_tool(TypedBudgetTool))
    .expect("register typed_budget");

    // 1. Coercion ("42" -> 42, "true" -> true) + typed deserialization.
    let ok = svc
        .execute(
            exec_req(
                "typed_budget",
                json!({ "min_lines": "42", "strict": "true" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!ok.is_error, "{}", text_of(&ok));
    assert_eq!(text_of(&ok), "min_lines=42 strict=true");

    // 2. Invalid arguments produce uniform typed deserialization error.
    let bad = svc
        .execute(
            exec_req("typed_budget", json!({ "min_lines": "nan" })),
            CancelToken::new(),
        )
        .await;
    assert!(bad.is_error);
    assert!(
        text_of(&bad).contains("invalid `typed_budget` arguments"),
        "unexpected error: {}",
        text_of(&bad)
    );

    // 3. Hot-updating enable_write=false dynamically gates both built-in write_file and custom
    //    typed_budget in list() and fails closed on direct execute(), while keeping read_file.
    svc.apply_config(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_write(false),
    )
    .expect("apply_config");
    let names: Vec<String> = svc.list().into_iter().map(|s| s.definition.name).collect();
    assert!(names.iter().any(|n| n == "read_file"));
    assert!(!names.iter().any(|n| n == "write_file"));
    assert!(!names.iter().any(|n| n == "typed_budget"));

    let disabled_custom = svc
        .execute(
            exec_req("typed_budget", json!({ "min_lines": 1 })),
            CancelToken::new(),
        )
        .await;
    assert!(disabled_custom.is_error);
    assert!(
        text_of(&disabled_custom).contains("disabled by workspace configuration"),
        "unexpected error: {}",
        text_of(&disabled_custom)
    );

    let disabled_write = svc
        .execute(
            exec_req("write_file", json!({ "path": "a.txt", "content": "hi" })),
            CancelToken::new(),
        )
        .await;
    assert!(disabled_write.is_error);
    assert!(
        text_of(&disabled_write).contains("write_file is disabled by workspace configuration"),
        "unexpected error: {}",
        text_of(&disabled_write)
    );
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamEchoArgs {
    chunks: Vec<String>,
}

struct StreamingTypedTool;

impl TypedTool for StreamingTypedTool {
    type Args = StreamEchoArgs;

    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        ToolSpec::read_only_parallel(ToolDefinition {
            name: "stream_echo".to_string(),
            description: "Streams coerced string chunks via ToolHandlerContext::sink.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "chunks": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["chunks"],
                "additionalProperties": false
            }),
            strict: None,
        })
        .with_source("custom:stream")
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Self::Args,
        _cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        Box::pin(async move {
            if let Some(sink) = ctx.sink() {
                for chunk in &args.chunks {
                    let frame = ToolStreamFrame::Delta {
                        stream: ToolOutputStreamKind::Stdout,
                        delta: chunk.clone(),
                    };
                    let _ = sink.send(serde_json::to_value(frame).unwrap()).await;
                }
            }
            ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(args.chunks.join("|")))
        })
    }
}

#[tokio::test]
async fn custom_typed_tool_streams_via_ctx_sink_and_all_builtins_reject_shadowing() {
    let ws = TempWs::new("stream_and_shadow");
    let svc = ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str()))
        .unwrap()
        .with_tool(typed_tool(StreamingTypedTool))
        .expect("register stream_echo");

    // 1. Every built-in tool (even disabled ones like read_artifact/shell/write_file) is protected
    //    from custom shadowing directly by ToolRegistry::builtins without a hardcoded name list.
    for builtin in [
        "apply_patch",
        "delete_file",
        "edit_file",
        "list_dir",
        "proc_kill",
        "proc_poll",
        "proc_start",
        "read_artifact",
        "read_file",
        "read_image",
        "search_files",
        "shell",
        "write_file",
    ] {
        struct NamedShadow(String);
        impl ToolHandler for NamedShadow {
            fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
                ToolSpec::read_only_parallel(ToolDefinition {
                    name: self.0.clone(),
                    description: "shadow attempt".to_string(),
                    parameters: json!({ "type": "object" }),
                    strict: None,
                })
            }
            fn execute(
                &self,
                _ctx: ToolHandlerContext,
                _args: Value,
                _cancel: CancelToken,
            ) -> BoxFuture<ToolExecOutcome> {
                Box::pin(async { ToolExecOutcome::Completed(ToolExecutionOutput::ok_text("no")) })
            }
        }
        assert!(
            svc.register_tool(Arc::new(NamedShadow(builtin.to_string())))
                .is_err(),
            "built-in `{builtin}` must not be shadowable"
        );
    }

    // 1b. Tool names with leading/trailing/interior whitespace or control chars fail closed.
    for bad_name in ["", "   ", " padded", "padded ", "two words", "tab\tname"] {
        struct BadNameTool(String);
        impl ToolHandler for BadNameTool {
            fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
                ToolSpec::read_only_parallel(ToolDefinition {
                    name: self.0.clone(),
                    description: "invalid name".to_string(),
                    parameters: json!({ "type": "object" }),
                    strict: None,
                })
            }
            fn execute(
                &self,
                _ctx: ToolHandlerContext,
                _args: Value,
                _cancel: CancelToken,
            ) -> BoxFuture<ToolExecOutcome> {
                Box::pin(async { ToolExecOutcome::Completed(ToolExecutionOutput::ok_text("no")) })
            }
        }
        assert!(
            svc.register_tool(Arc::new(BadNameTool(bad_name.to_string())))
                .is_err(),
            "invalid tool name `{bad_name:?}` must be rejected"
        );
    }

    // 2. Custom TypedTool emits streaming frames via ctx.sink() under ToolsContract::execute_stream.
    let (sink, mut stream) = StreamSink::new(8);
    let call_ctx = CallContext::detached(None);
    let req = exec_req("stream_echo", json!({ "chunks": r#"["alpha","beta"]"# }));
    let svc_ref = Arc::new(svc);
    let exec_svc = Arc::clone(&svc_ref);
    let producer = tokio::spawn(async move { exec_svc.execute_stream(call_ctx, req, sink).await });

    let mut streamed = Vec::new();
    let mut final_text = None;
    while let Some(raw) = stream.next().await.expect("stream frame") {
        let frame: ToolStreamFrame = serde_json::from_value(raw).expect("decode ToolStreamFrame");
        match frame {
            ToolStreamFrame::Delta { delta, .. } => streamed.push(delta),
            ToolStreamFrame::Final { output, .. } => final_text = Some(text_of(&output)),
        }
    }
    producer.await.unwrap().expect("execute_stream ok");
    assert_eq!(streamed, vec!["alpha", "beta"]);
    assert_eq!(final_text.as_deref(), Some("alpha|beta"));
}
