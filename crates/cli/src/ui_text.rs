//! Interactive display strings only. Slash commands, audit records and wire formats
//! are independent of the terminal language.
use std::sync::OnceLock;

static CHINESE: OnceLock<bool> = OnceLock::new();

fn language(value: &str) -> Option<bool> {
    let tag = value.trim().split(['_', '-', '.']).next()?;
    if tag.is_empty() || tag.eq_ignore_ascii_case("C") || tag.eq_ignore_ascii_case("POSIX") {
        return None;
    }
    Some(tag.eq_ignore_ascii_case("zh"))
}

fn detect() -> bool {
    for name in ["ELFIN_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(zh) = std::env::var(name).ok().as_deref().and_then(language) {
            return zh;
        }
    }
    #[cfg(windows)]
    if let Some(zh) = windows_registry::CURRENT_USER
        .open(r"Control Panel\International")
        .and_then(|key| key.get_string("LocaleName"))
        .ok()
        .as_deref()
        .and_then(language)
    {
        return zh;
    }
    false
}

/// Called once on the blocking side of the interactive CLI boundary.
pub(crate) fn initialize() {
    CHINESE.get_or_init(detect);
}

pub(crate) fn chinese() -> bool {
    CHINESE.get().copied().unwrap_or(false)
}

pub(crate) fn tr<'a>(en: &'a str, zh: &'a str) -> &'a str {
    if chinese() {
        zh
    } else {
        en
    }
}

pub(crate) fn action(name: &str) -> &str {
    match name {
        "read_file" => tr("Read", "读取"),
        "write_file" => tr("Write", "写入"),
        "edit_file" => tr("Edit", "编辑"),
        "list_dir" => tr("List", "列出"),
        "search_files" => tr("Search", "搜索"),
        "apply_patch" => tr("Patch", "补丁"),
        "delete_file" => tr("Delete", "删除"),
        "shell" => tr("Shell", "命令"),
        "proc_start" => tr("Start", "启动进程"),
        "proc_poll" => tr("Check", "查询进程"),
        "proc_kill" => tr("Stop", "停止进程"),
        _ => name,
    }
}

pub(crate) fn description<'a>(cmd: &str, fallback: &'a str) -> &'a str {
    tr(
        fallback,
        match cmd.trim() {
            "/help" => "查看用法和快捷键",
            "/settings setup" => "配置服务商、接口协议、地址、密钥和模型",
            "/settings" => "打开设置",
            "/settings show" => "查看当前配置",
            "/settings profile" => "管理模型配置",
            "/settings base_url" => "设置服务地址",
            "/settings api_key" => "设置 API 密钥",
            "/settings model" => "设置默认模型",
            "/model" => "切换模型或配置",
            "/permissions" => "查看访问权限和审批规则",
            "/resume" | "/sessions" | "/switch" => "搜索、预览或继续会话",
            "/new" => "开始新会话",
            "/copy" => "复制上次回答",
            "/expand" => "查看工具与推理详情",
            "/clear" => "清屏，保留上下文",
            "/compact" => "压缩会话历史",
            "/delete" => "删除指定会话",
            "/thinking" => "展开或收起推理过程",
            "/reasoning" => "查看或设置推理强度",
            "/image" => "附加本地图片",
            "/fork" => "从当前会话创建分支",
            "/mode" => "切换界面模式",
            "/web" => "查看或调整联网工具",
            "/shell" => "切换工作区 Shell 工具",
            "/diff" => "查看最近一次含已确认文件修改的任务及相隔轮次",
            "/undo" => "起草撤销最近一次已确认修改的请求",
            "/stats" => "查看本次会话和上轮统计",
            "/exit" => "退出 Elfin",
            _ => fallback,
        },
    )
}

pub(crate) fn quick_help() -> &'static str {
    tr(
        concat!(
            "\n  Getting started\n",
            "    /settings setup   Connect a provider\n",
            "    /model            Choose a model\n",
            "    /permissions      Check access\n\n",
            "  Ask in your own words, e.g.\n",
            "    Explain @README.md in three points\n\n",
            "  / or @    Browse commands or files\n",
            "  ↑ ↓       Select    Tab   Insert\n",
            "  Enter     Send      Esc   Stop\n",
            "  Ctrl+N    New line  Ctrl+O   Details\n\n",
            "  /diff     Inspect edits    /undo   Draft undo\n",
            "  /resume   /new   /stats   /exit   /help all\n\n",
        ),
        concat!(
            "\n  开始使用\n",
            "    /settings setup   连接模型服务\n",
            "    /model            切换模型\n",
            "    /permissions      查看权限与审批\n\n",
            "  直接描述你想完成的事，例如\n",
            "    根据 @README.md 说明如何运行测试\n\n",
            "  / 命令   @ 文件   ↑↓ 选择   Tab 补全\n",
            "  Enter 发送        Ctrl+N 换行\n",
            "  Esc 停止          Ctrl+O 查看详情\n\n",
            "  /diff 变更     /undo 起草撤销请求\n",
            "  /resume 继续   /new 新会话   /exit 退出\n",
            "  /stats 统计    /help all 完整命令表\n\n",
        ),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn locale_tags_respect_explicit_language_and_neutral_fallback() {
        assert_eq!(super::language("zh_CN.UTF-8"), Some(true));
        assert_eq!(super::language("zh-Hans"), Some(true));
        assert_eq!(super::language("en-US"), Some(false));
        assert_eq!(super::language("C.UTF-8"), None);
    }
}
