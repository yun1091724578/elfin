# Apple HIG Layout · 平台规范、尺寸类与 Web/Desktop 落地参考

本文档为 [SKILL.md](../SKILL.md) 的扩展参考，完整保留 Apple Human Interface Guidelines — Layout 的细则及面向 Web / Tauri / Electron / 跨平台桌面应用的 CSS 实现映射。

---

## 1. 双轴尺寸类矩阵（Size Classes）

Apple HIG 强调**以可用空间（水平 × 垂直）而非设备类型或横竖屏**决定布局。在可缩放桌面应用与响应式 Web 中，应同时处理 4 种组合：

| 组合（宽 × 高） | 典型桌面 / 多任务场景 | 推荐布局响应 |
| :--- | :--- | :--- |
| **Regular W × Regular H**（宽且高） | 常规桌面窗口（≥ 1200×760） | 侧栏常驻 + 居中可读列（680–760px）+ 按需展开右侧检视面板 |
| **Compact W × Regular H**（窄但高） | 桌面左右分屏（≤ 960px 宽）、竖屏平板 | 侧栏切换为覆盖式抽屉（保留顶栏切换钮）；检视器改为抽屉或弹窗；顶栏保留核心标题、次级动作收入 `···` |
| **Regular W × Compact H**（宽但矮） | 上下分屏、笔记本矮窗（≤ 680px 高） | 压缩空态顶部留白与插画尺寸；收紧纵向块间距；顶栏与输入区采用紧凑内边距，绝不让输入区被裁切 |
| **Compact W × Compact H**（窄且矮） | 角落小窗、迷你悬浮态 | 单列焦点模式：仅保留极简顶栏（返回/抽屉 + 标题 + 主操作）+ 内容流 + 单行自适应输入区 |

### 尺寸类切换不变式
1. **功能完整性不变**：不能因窗口缩小而移除关键功能入口（例如隐藏侧栏必须配对可见的展开按钮）。
2. **范式辨识度不变**：保持应用在本平台上的交互习惯一致，不因一次拖拽缩放突然跳变成陌生布局。
3. **极值优先验证**：开发与评审时，优先检查**最大画幅**与**最小画幅**（以及长文案本地化与 150% 字号放大）。

---

## 2. 视觉层次与材质实现（Liquid Glass / Scroll Edge Effect）

Apple HIG（含 Liquid Glass 指导）强调**控件与内容分离**，在 Web / WebView 桌面应用中可用现代 CSS 优雅落地：

### 滚动边缘浮层（Scroll Edge Effect）
用柔和的半透明毛玻璃 + 渐隐遮罩取代生硬的 1px 实色切割线：

```css
/* 顶部悬浮控件条：内容可滚入其下方，边缘柔化 */
.canvas-header {
  position: sticky;
  top: 0;
  z-index: 20;
  background: color-mix(in oklch, var(--bg) 78%, transparent);
  backdrop-filter: blur(14px) saturate(1.1);
  /* 仅在滚动后浮现极轻的分隔阴影，静止时保持无边界通透 */
}

/* 底部悬浮输入区上方的自然渐隐过渡 */
.composer-wrap::before {
  content: "";
  position: absolute;
  inset-inline: 0;
  top: -32px;
  height: 32px;
  background: linear-gradient(to bottom, transparent, var(--bg));
  pointer-events: none;
}
```

### 全幅背景延伸（Background Extension）
当应用带有主题纹理、山水画或背景图时，不要将其局限在主内容盒（`.main`）内部并被侧栏硬切，而应：
- 将背景挂在根容器上，让侧栏与顶栏以轻微半透明叠加其上（如 `color-mix(in oklch, var(--side) 84%, transparent)` + `backdrop-filter: blur(16px)`），使画面完整呼吸。
- 若侧栏会遮挡重要构图主体，可对边缘背景应用柔和渐变遮罩或镜像模糊延展。

### 逻辑方向与字号弹性（RTL & Dynamic Type）
- 使用 `margin-inline-start` / `padding-inline` / `inset-inline-end` 替代硬编码 `left`/`right`。
- 列表行、顶栏、按钮避免写死 `height: 36px`；改用 `min-height: 2.25rem; padding-block: 0.375rem;`。
- 关键横向组合支持在紧凑宽度或大字号时 `flex-wrap: wrap` 或切换纵向堆叠。

---

## 3. 各平台专项约束速查

### macOS / 桌面端（Desktop）
- **避免在窗口底部放置控件或关键信息**：用户经常将桌面窗口向下拖出屏幕底沿，或被 Dock / Windows 任务栏遮挡。将关键操作、状态与告警放在顶部或内容上下文中。
- **避让顶部硬件遮挡区**：如 MacBook 摄像头刘海区域与系统窗口控制按钮安全区。
- **支持自由缩放与合理的最小/最大尺寸**：用 `min-width` / `max-width` 防止重叠或过宽难读，而非禁止用户调整窗口大小。

### iOS / iPadOS
- 严格遵循安全区（Dynamic Island、Home Indicator、状态栏、标签栏）。
- 充分利用 iPad 宽屏与多任务尺寸类：宽屏可用 Sidebar，窄屏切换为 Tab Bar 或抽屉导航。

### visionOS（对超大屏桌面同样有启发）
- **大窗口水平居中**：当窗口拉得非常宽时，保持核心内容与导航控件居中并限制最大宽度（如 Safari 导航栏设定最大宽度，避免控件飞到视野两端）。
- **辅助内容独立成窗/面板**：不要把大段辅助信息硬塞进悬浮工具条（Ornament），而是用相邻面板或独立窗口承载。
- **控件间充足留白**：避免 hover / 聚焦高亮遮挡相邻元素（visionOS 建议按钮中心距 ≥ 60pt；桌面端同理需保证 hover/focus ring 绝不挤占文字或邻近按钮）。
- **3D / 强动效克制使用**：只在有明确语义价值的时刻出现，且内嵌于安全边界内。

### tvOS（对网格与分组节奏有启发）
- **安全边距**：主内容远离屏幕边缘（tvOS 规范上下 60pt、左右 80pt；桌面与大屏同理保持稳定外留白）。
- **分组标题的非对称留白**：带标题的分组，标题**上方**与上一组的间距必须明显大于标题**下方**与本组内容的间距（格式塔接近性原则）。
- **网格间距严格一致**：不一致的间距会破坏扫视节奏。
- **聚焦态预留扩张空间**：hover / focus 放大或外发光不得压盖重要文本。

### watchOS（对窄区域与工具条密度有启发）
- **严格限制同行控件数量**：紧凑区域一行最多 **3 个图标按钮** 或 **2 个文字按钮**；文字按钮在空间紧张时宁可通栏纵向排列，也不挤成难以点击的窄胶囊。
