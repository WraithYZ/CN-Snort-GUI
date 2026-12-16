using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SnortChs
{
    public class Alert
    {
        public string Time;
        public int Priority;
        public string Sid;
        public string Rev;
        public string Msg;
        public string Proto;
        public string Src;
        public string Dst;
        public string Explain;
        public string Raw;
    }

    /// <summary>协议占比图：堆叠总条 + 每协议横向进度条</summary>
    public class ProtoChart : Panel
    {
        private static readonly string[] Order = { "TCP", "UDP", "ICMP", "其他" };
        private static readonly Color[] Colors = {
            Color.FromArgb(47, 128, 237),
            Color.FromArgb(155, 81, 224),
            Color.FromArgb(242, 153, 74),
            Color.FromArgb(149, 165, 166)
        };

        public Dictionary<string, long> Counts = new Dictionary<string, long>();
        public long Total;

        public ProtoChart()
        {
            DoubleBuffered = true;
            BackColor = Color.White;
            ResizeRedraw = true;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
            int pad = 14;
            int w = Width - pad * 2;

            using (var fTitle = new Font("微软雅黑", 10F, FontStyle.Bold))
            using (var fSmall = new Font("微软雅黑", 8.5F))
            using (var fBold = new Font("微软雅黑", 8.5F, FontStyle.Bold))
            using (var brText = new SolidBrush(Color.FromArgb(60, 66, 76)))
            using (var brDim = new SolidBrush(Color.FromArgb(130, 138, 148)))
            using (var brTrack = new SolidBrush(Color.FromArgb(236, 238, 242)))
            {
                g.DrawString("流量协议占比", fTitle, brText, pad, 8);
                g.DrawString(Total > 0 ? "共 " + Total.ToString("N0") + " 个报文" : "暂无数据", fSmall, brDim, pad, 32);

                // 堆叠总条
                int yStack = 54;
                int hStack = 16;
                var rectStack = new Rectangle(pad, yStack, w, hStack);
                g.FillRectangle(brTrack, rectStack);
                if (Total > 0)
                {
                    float x = pad;
                    foreach (var name in Order)
                    {
                        long c;
                        if (!Counts.TryGetValue(name, out c) || c <= 0) continue;
                        float segW = (float)w * c / Total;
                        using (var br = new SolidBrush(Colors[Array.IndexOf(Order, name)]))
                            g.FillRectangle(br, x, yStack, Math.Max(1f, segW), hStack);
                        x += segW;
                    }
                }

                // 每个协议的横向进度条
                int rowY = yStack + hStack + 14;
                int barH = 10;
                int labelW = 42;
                int pctW = 54;
                int trackX = pad + labelW;
                int trackW = Math.Max(60, w - labelW - pctW - 8);
                foreach (var name in Order)
                {
                    long c;
                    Counts.TryGetValue(name, out c);
                    double pct = Total > 0 ? (double)c * 100.0 / Total : 0;

                    using (var br = new SolidBrush(Colors[Array.IndexOf(Order, name)]))
                        g.FillRectangle(br, pad, rowY + 3, 8, 8);
                    g.DrawString(name, fBold, brText, pad + 13, rowY);

                    var track = new Rectangle(trackX, rowY + 5, trackW, barH);
                    g.FillRectangle(brTrack, track);
                    int fillW = (int)Math.Round(trackW * pct / 100.0);
                    if (fillW > 0)
                    {
                        using (var br = new SolidBrush(Colors[Array.IndexOf(Order, name)]))
                            g.FillRectangle(br, trackX, rowY + 5, fillW, barH);
                    }

                    g.DrawString(pct.ToString("0.0") + "%", fSmall, brText, trackX + trackW + 6, rowY);
                    rowY += 24;
                }
            }
        }
    }

    public class MainForm : Form
    {
        // ---------- 控件 ----------
        private ComboBox cboSnortDir;
        private Button btnScan;
        private ComboBox cboNic;
        private TextBox txtConf;
        private TextBox txtLogDir;
        private DataGridView grid;
        private Label lblStats;
        private ProtoChart chart;
        private PpsChart ppsChart;
        private TopPortsChart topPorts;
        private Label lblBar;
        private Label lblNotice;
        private Timer timer;
        private Button btnStart, btnStop, btnClear, btnExport, btnOpenLog, btnReload, btnAutoNic, btnTrace;
        private Button btnEnv;
        private Button btnDeploy;
        private int savedNicIndex = -1;
        private ContextMenuStrip menuRow;
        private ToolTip tips;
        private Panel pnlDep;
        private Label lblDep;
        private Button btnDepInstall, btnDepIgnore;
        private readonly Queue<DepItem> depQueue = new Queue<DepItem>();

        // ---------- 状态 ----------
        private Process snortProc;
        private string alertFile;
        /// <summary>单个告警日志超过该大小（MB）时自动归档</summary>
        private int logMaxMB = 50;
        private long readOffset;
        private readonly List<Alert> alerts = new List<Alert>();
        private readonly string iniPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "设置.ini");
        private int lastCount;
        private readonly Dictionary<string, long> protoCounts = new Dictionary<string, long>();
        private long protoTotal;
        private readonly object protoLock = new object();
        private readonly StringBuilder snortErr = new StringBuilder();
        private readonly Dictionary<int, int> portCounts = new Dictionary<int, int>();
        private long lastPpsTotal;
        private int lastApsCount;
        private DateTime lastSampleAt = DateTime.MinValue;

        // 常见 Snort 告警短语 → 中文
        private static readonly Dictionary<string, string> PhraseMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            {"ICMP ping detected", "检测到 ICMP Ping 探测"},
            {"Ping", "Ping 探测"},
            {"ICMP", "ICMP 协议"},
            {"attempted-recon", "扫描/侦察尝试"},
            {"Attempted Information Leak", "尝试信息泄露"},
            {"SCAN", "端口/主机扫描"},
            {"nmap", "Nmap 扫描"},
            {"SSH", "SSH 远程登录"},
            {"Telnet", "Telnet 明文登录"},
            {"FTP", "FTP 文件传输"},
            {"login", "登录认证尝试"},
            {"login attempt", "登录尝试"},
            {"bad login", "异常登录"},
            {"Bad Traffic", "可疑流量"},
            {"Web Application Attack", "Web 应用攻击"},
            {"SQL Injection", "SQL 注入"},
            {"XSS", "跨站脚本攻击"},
            {"Cross Site Scripting", "跨站脚本攻击"},
            {"directory traversal", "目录穿越"},
            {"shellcode", "ShellCode 载荷"},
            {"Trojan", "木马"},
            {"Virus", "病毒"},
            {"Malware", "恶意软件"},
            {"backdoor", "后门"},
            {"exploit", "漏洞利用"},
            {"overflow", "缓冲区溢出"},
            {"buffer overflow", "缓冲区溢出"},
            {"Denial of Service", "拒绝服务攻击"},
            {"DoS", "拒绝服务"},
            {"brute force", "暴力破解"},
            {"SMB", "SMB 共享协议"},
            {"NetBIOS", "NetBIOS 名称服务"},
            {"DNS", "DNS 查询"},
            {"HTTP", "HTTP 流量"},
            {"TLS", "TLS 加密流量"},
            {"SSL", "SSL 加密流量"},
            {"User-Agent", "浏览器标识"},
            {"P2P", "P2P 文件共享"},
            {"BitTorrent", "BT 下载"},
            {"policy violation", "违反策略"},
            {"Potentially Bad Traffic", "潜在恶意流量"},
            {"Unknown Traffic", "未知流量"},
            {"Protocol Command Decode", "协议命令解析"},
            {"reset", "连接重置"},
            {"Denied", "被拒绝"}
        };

        public MainForm()
        {
            Text = "Snort 中文控制面板";
            Width = 1180;
            Height = 840;
            MinimumSize = new Size(1000, 700);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("微软雅黑", 9F);
            BackColor = Color.FromArgb(246, 247, 250);
            BuildUi();
            LoadSettings();
            AttachExistingLog();
            RefreshStats();
            timer = new Timer();
            timer.Interval = 1000;
            timer.Tick += Timer_Tick;
            timer.Start();

            // 启动后延迟检查依赖，避免阻塞界面
            var depTimer = new System.Windows.Forms.Timer { Interval = 1000 };
            depTimer.Tick += delegate
            {
                depTimer.Stop();
                depTimer.Dispose();
                if (SnortExe == null && HasBundle())
                {
                    OpenDeploy(true);
                }
                else
                {
                    CheckDependencies();
                }
            };
            depTimer.Start();
        }

        /// <summary>本 exe 是否内嵌了原版 Snort 安装包</summary>
        private static bool HasBundle()
        {
            try
            {
                using (var s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("snort.zip"))
                {
                    return s != null;
                }
            }
            catch { return false; }
        }

        // ---------- 界面 ----------
        private void BuildUi()
        {
            var top = new Panel { Dock = DockStyle.Top, Height = 116, BackColor = Color.White, Padding = new Padding(12, 10, 12, 10) };

            var lbl1 = new Label { Text = "Snort 目录", AutoSize = true, Location = new Point(14, 14) };
            cboSnortDir = new ComboBox { Location = new Point(94, 11), Width = 388, DropDownStyle = ComboBoxStyle.DropDown };
            cboSnortDir.SelectedIndexChanged += delegate { ApplySnortDirFromCombo(); };
            var btnPick = new Button { Text = "选择…", Location = new Point(488, 10), Width = 56, Height = 25 };
            btnScan = new Button { Text = "自动查找", Location = new Point(548, 10), Width = 78, Height = 25 };

            var lbl2 = new Label { Text = "监听网卡", AutoSize = true, Location = new Point(648, 14) };
            cboNic = new ComboBox { Location = new Point(716, 11), Width = 336, DropDownStyle = ComboBoxStyle.DropDownList };
            btnAutoNic = new Button { Text = "自动选择", Location = new Point(1058, 10), Width = 96, Height = 25 };
            cboNic.SelectionChangeCommitted += delegate
            {
                var picked = cboNic.SelectedItem as NicItem;
                if (picked != null) { savedNicIndex = picked.Index; SaveSettings(); }
            };

            var lbl3 = new Label { Text = "配置文件", AutoSize = true, Location = new Point(14, 48) };
            txtConf = new TextBox { Location = new Point(94, 45), Width = 470 };
            var btnConf = new Button { Text = "选择…", Location = new Point(572, 44), Width = 62, Height = 25 };

            var lbl4 = new Label { Text = "日志目录", AutoSize = true, Location = new Point(648, 48) };
            txtLogDir = new TextBox { Location = new Point(716, 45), Width = 420 };

            btnStart = new Button { Text = "▶ 开始监听", Location = new Point(94, 80), Width = 104, Height = 28, BackColor = Color.FromArgb(33, 150, 83), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnStop = new Button { Text = "■ 停止", Location = new Point(206, 80), Width = 84, Height = 28, Enabled = false };
            btnClear = new Button { Text = "清空列表", Location = new Point(298, 80), Width = 88, Height = 28 };
            btnExport = new Button { Text = "导出 CSV", Location = new Point(394, 80), Width = 88, Height = 28 };
            btnTrace = new Button { Text = "溯源", Location = new Point(486, 80), Width = 76, Height = 28 };
            btnOpenLog = new Button { Text = "打开日志目录", Location = new Point(566, 80), Width = 106, Height = 28 };
            btnReload = new Button { Text = "刷新网卡", Location = new Point(676, 80), Width = 88, Height = 28 };
            btnEnv = new Button { Text = "环境自检", Location = new Point(772, 80), Width = 80, Height = 28, BackColor = Color.FromArgb(238, 240, 245), FlatStyle = FlatStyle.Flat };
            btnDeploy = new Button { Text = "一键部署", Location = new Point(858, 80), Width = 88, Height = 28, BackColor = Color.FromArgb(33, 110, 200), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };

            lblNotice = new Label
            {
                Location = new Point(954, 82),
                Width = 212,
                Height = 24,
                ForeColor = Color.FromArgb(196, 120, 0),
                Text = ""
            };

            btnPick.Click += delegate { PickSnortDir(); };
            btnScan.Click += delegate { AutoFindSnort(true); };
            btnConf.Click += delegate { PickConf(); };
            btnStart.Click += delegate { StartSnort(); };
            btnStop.Click += delegate { StopSnort(); };
            btnClear.Click += delegate { ClearAlerts(); };
            btnExport.Click += delegate { ExportCsv(); };
            btnTrace.Click += delegate { TraceAlert(); };
            btnOpenLog.Click += delegate { OpenLogDir(); };
            btnReload.Click += delegate { LoadNics(); };
            btnAutoNic.Click += delegate { AutoSelectNic(true); };
            btnEnv.Click += delegate { OpenEnvCheck(); };
            btnDeploy.Click += delegate { OpenDeploy(false); };

            top.Controls.AddRange(new Control[] { lbl1, cboSnortDir, btnPick, btnScan, lbl2, cboNic, btnAutoNic,
                lbl3, txtConf, btnConf, lbl4, txtLogDir,
                btnStart, btnStop, btnClear, btnExport, btnTrace, btnOpenLog, btnReload, btnEnv, btnDeploy, lblNotice });

            grid = new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = false,
                BackgroundColor = Color.White,
                BorderStyle = BorderStyle.None,
                GridColor = Color.FromArgb(230, 232, 236)
            };
            grid.Columns.Add("时间", "时间");
            grid.Columns.Add("级别", "级别");
            grid.Columns.Add("规则", "规则（SID）");
            grid.Columns.Add("消息", "告警消息");
            grid.Columns.Add("说明", "中文说明");
            grid.Columns.Add("协议", "协议");
            grid.Columns.Add("源", "源地址");
            grid.Columns.Add("目标", "目标地址");
            grid.Columns["时间"].FillWeight = 104;
            grid.Columns["级别"].FillWeight = 32;
            grid.Columns["规则"].FillWeight = 62;
            grid.Columns["消息"].FillWeight = 142;
            grid.Columns["说明"].FillWeight = 118;
            grid.Columns["协议"].FillWeight = 40;
            grid.Columns["源"].FillWeight = 76;
            grid.Columns["目标"].FillWeight = 76;
            grid.ColumnHeadersDefaultCellStyle.Font = new Font("微软雅黑", 9F, FontStyle.Bold);
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(238, 240, 245);
            grid.RowTemplate.Height = 24;
            grid.CellDoubleClick += Grid_CellDoubleClick;

            var right = new Panel { Dock = DockStyle.Right, Width = 340, BackColor = Color.White, Padding = new Padding(12) };

            chart = new ProtoChart { Dock = DockStyle.Top, Height = 176 };
            chart.Counts = protoCounts;
            ppsChart = new PpsChart { Dock = DockStyle.Top, Height = 142 };
            topPorts = new TopPortsChart { Dock = DockStyle.Top, Height = 140, Counts = portCounts, Names = PortNames };

            var lblTitle = new Label
            {
                Text = "告警统计",
                Font = new Font("微软雅黑", 10F, FontStyle.Bold),
                Dock = DockStyle.Top,
                Height = 28,
                Padding = new Padding(0, 6, 0, 0)
            };
            lblStats = new Label { Dock = DockStyle.Fill, AutoSize = false, Text = "", Padding = new Padding(0, 2, 0, 0) };

            right.Controls.Add(lblStats);
            right.Controls.Add(lblTitle);
            right.Controls.Add(topPorts);
            right.Controls.Add(ppsChart);
            right.Controls.Add(chart);

            var bar = new Panel { Dock = DockStyle.Bottom, Height = 30, BackColor = Color.FromArgb(238, 240, 245) };
            lblBar = new Label { Text = "就绪", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(10, 0, 0, 0) };
            var lblFooter = new Label
            {
                Text = "本工具仅供学习参考",
                Dock = DockStyle.Right,
                Width = 150,
                TextAlign = ContentAlignment.MiddleRight,
                Padding = new Padding(0, 0, 12, 0),
                ForeColor = Color.FromArgb(130, 138, 148)
            };
            bar.Controls.Add(lblBar);
            bar.Controls.Add(lblFooter);

            // 依赖提示栏（默认隐藏，检测到未安装时出现）
            pnlDep = new Panel
            {
                Dock = DockStyle.Top,
                Height = 38,
                BackColor = Color.FromArgb(255, 248, 225),
                Visible = false,
                Padding = new Padding(0, 6, 8, 6)
            };
            lblDep = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(14, 0, 0, 0),
                ForeColor = Color.FromArgb(150, 90, 0),
                Text = ""
            };
            btnDepInstall = new Button
            {
                Text = "立即安装",
                Dock = DockStyle.Right,
                Width = 96,
                Height = 26,
                BackColor = Color.FromArgb(255, 193, 7),
                FlatStyle = FlatStyle.Flat
            };
            btnDepIgnore = new Button { Text = "暂不", Dock = DockStyle.Right, Width = 64, Height = 26 };
            btnDepInstall.Click += delegate { InstallCurrentDep(); };
            btnDepIgnore.Click += delegate { SkipCurrentDep(); };
            pnlDep.Controls.Add(lblDep);
            pnlDep.Controls.Add(btnDepInstall);
            pnlDep.Controls.Add(btnDepIgnore);

            Controls.Add(grid);
            Controls.Add(right);
            Controls.Add(bar);
            Controls.Add(pnlDep);
            Controls.Add(top);

            menuRow = new ContextMenuStrip();
            menuRow.Items.Add("溯源分析（本机进程 / 反查）", null, delegate { TraceAlert(); });
            menuRow.Items.Add("查看原始告警", null, delegate { ShowRaw(); });
            menuRow.Items.Add("复制该行", null, delegate { CopyRow(); });
            grid.ContextMenuStrip = menuRow;

            tips = new ToolTip();
            tips.SetToolTip(btnStart, "以 IDS 模式启动 Snort（需要管理员权限）");
            tips.SetToolTip(cboNic, "选择要监听的网卡，编号来自 snort -W");
            tips.SetToolTip(btnAutoNic, "自动挑选正在联网的物理网卡（有默认网关、非虚拟网卡）");
            tips.SetToolTip(btnEnv, "检查 Snort 安装环境，一键修复路径/依赖并生成 Windows 可用配置");
            tips.SetToolTip(btnDeploy, "内置原版 Snort 2.9.20-WIN64，一键安装到本机并自动生成可用配置");

            UpdateAdminNotice();
        }

        private void UpdateAdminNotice()
        {
            if (IsAdmin())
            {
                lblNotice.ForeColor = Color.FromArgb(33, 150, 83);
                lblNotice.Text = "● 管理员权限 · 可抓包";
            }
            else
            {
                lblNotice.ForeColor = Color.FromArgb(196, 120, 0);
                lblNotice.Text = "○ 非管理员 · 可直接抓包";
                lblNotice.Cursor = Cursors.Hand;
                lblNotice.Click += delegate { RelaunchAsAdmin(); };
            }
        }

        private static bool IsAdmin()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        private void RelaunchAsAdmin()
        {
            try
            {
                SaveSettings();
                var psi = new ProcessStartInfo(Application.ExecutablePath);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show("提权失败：" + ex.Message, "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        // ---------- 配置 ----------
        private string SnortExe
        {
            get
            {
                var dir = cboSnortDir.Text.Trim();
                if (dir.Length == 0) return null;
                var p = Path.Combine(dir, "bin\\snort.exe");
                return File.Exists(p) ? p : null;
            }
        }

        private void LoadSettings()
        {
            var candidates = new List<string>();
            if (File.Exists(iniPath))
            {
                try
                {
                    foreach (var line in File.ReadAllLines(iniPath, Encoding.UTF8))
                    {
                        var i = line.IndexOf('=');
                        if (i <= 0) continue;
                        var k = line.Substring(0, i).Trim();
                        var v = line.Substring(i + 1).Trim();
                        if (k == "Snort目录" && v.Length > 0) candidates.Add(v);
                        if (k == "配置文件" && txtConf.Text.Length == 0) txtConf.Text = v;
                        if (k == "日志目录" && txtLogDir.Text.Length == 0) txtLogDir.Text = v;
                        if (k == "网卡编号") { int ni2; if (int.TryParse(v, out ni2)) savedNicIndex = ni2; }
                        if (k == "日志上限MB") { int mb; if (int.TryParse(v, out mb) && mb >= 1 && mb <= 4096) logMaxMB = mb; }
                    }
                }
                catch { }
            }
            candidates.Add(@"C:\Snort");
            candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Snort"));
            candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Snort"));
            candidates.Add(@"D:\Snort");

            foreach (var c in candidates)
            {
                if (File.Exists(Path.Combine(c, "bin\\snort.exe"))) { cboSnortDir.Text = c; break; }
            }
            if (cboSnortDir.Text.Length == 0 && candidates.Count > 0) cboSnortDir.Text = candidates[0];

            if (txtConf.Text.Length == 0 && cboSnortDir.Text.Length > 0)
            {
                var testConf = Path.Combine(cboSnortDir.Text, "etc\\test.conf");
                var mainConf = Path.Combine(cboSnortDir.Text, "etc\\snort.conf");
                if (File.Exists(testConf)) txtConf.Text = testConf;
                else if (File.Exists(mainConf)) txtConf.Text = mainConf;
            }
            if (txtLogDir.Text.Length == 0 && cboSnortDir.Text.Length > 0)
                txtLogDir.Text = Path.Combine(cboSnortDir.Text, "log");

            LoadNics();

            // 既没有保存记录、也没在常见位置命中，就自动全盘检索一次
            if (SnortExe == null) AutoFindSnort(false);
        }

        private void SaveSettings()
        {
            try
            {
                var sb = new StringBuilder();
                sb.AppendLine("Snort目录=" + cboSnortDir.Text.Trim());
                sb.AppendLine("配置文件=" + txtConf.Text.Trim());
                sb.AppendLine("日志目录=" + txtLogDir.Text.Trim());
                if (savedNicIndex >= 0) sb.AppendLine("网卡编号=" + savedNicIndex);
                sb.AppendLine("日志上限MB=" + logMaxMB);
                File.WriteAllText(iniPath, sb.ToString(), new UTF8Encoding(true));
            }
            catch { }
        }

        private void AttachExistingLog()
        {
            if (alerts.Count > 0) return;   // 已经载入过就不要重复载入
            var dir = txtLogDir.Text.Trim();
            if (dir.Length == 0) return;
            var f = Path.Combine(dir, "alert.ids");
            if (!File.Exists(f)) { alertFile = f; readOffset = 0; return; }
            alertFile = f;
            readOffset = 0;
            try
            {
                using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                {
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        var a = ParseLine(line);
                        if (a != null) AddAlert(a);
                    }
                }
                if (alerts.Count > 0) lblBar.Text = "已载入历史告警 " + alerts.Count + " 条";
                readOffset = new FileInfo(f).Length;   // 关键：载入后把读取位置推到文件末尾，避免重复读取
            }
            catch { }
        }

        // ---------- 自动检索 Snort 安装路径 ----------
        private volatile bool scanning;
        private volatile bool scanCancel;

        private void AutoFindSnort(bool interactive)
        {
            if (scanning) return;
            scanning = true;
            scanCancel = false;
            btnScan.Enabled = false;
            lblBar.Text = "正在检索 Snort 安装…";

            var t = new System.Threading.Thread(delegate ()
            {
                var found = new List<string>();
                try
                {
                    Report("正在检查注册表…");
                    AddDir(FromRegistry(), found);
                    Report("正在检查 PATH 环境变量…");
                    AddDir(FromPath(), found);
                    Report("正在检查常见目录…");
                    AddDir(CommonDirs(), found);

                    if (!scanCancel)
                    {
                        foreach (var drive in ReadyDrives())
                        {
                            if (scanCancel) break;
                            if (FoundEnough(found)) break;
                            ScanDrive(drive, found);
                        }
                    }
                }
                catch (Exception ex)
                {
                    Report("检索异常：" + ex.Message);
                }

                BeginInvoke((Action)delegate
                {
                    scanning = false;
                    btnScan.Enabled = true;
                    ApplyFound(found, interactive);
                });
            });
            t.IsBackground = true;
            t.Start();
        }

        private void Report(string msg)
        {
            try
            {
                BeginInvoke((Action)delegate { lblBar.Text = msg; });
            }
            catch { }
        }

        private static bool FoundEnough(List<string> found)
        {
            return found.Count >= 8;
        }

        private static void AddDir(IEnumerable<string> dirs, List<string> found)
        {
            foreach (var d in dirs)
            {
                if (string.IsNullOrEmpty(d)) continue;
                var dir = d.Trim().Trim('"').TrimEnd('\\', '/');
                if (dir.Length == 0) continue;
                try { dir = Path.GetFullPath(dir); } catch { }   // 规范化 "Z:xxx" 这类驱动器相对路径
                if (!File.Exists(Path.Combine(dir, "bin\\snort.exe"))) continue;
                if (!found.Any(x => string.Equals(x, dir, StringComparison.OrdinalIgnoreCase))) found.Add(dir);
            }
        }

        private static IEnumerable<string> FromRegistry()
        {
            var result = new List<string>();
            var roots = new[] {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            {
                foreach (var root in roots)
                {
                    try
                    {
                        using (var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
                        using (var key = baseKey.OpenSubKey(root))
                        {
                            if (key == null) continue;
                            foreach (var sub in key.GetSubKeyNames())
                            {
                                using (var sk = key.OpenSubKey(sub))
                                {
                                    if (sk == null) continue;
                                    var name = sk.GetValue("DisplayName") as string;
                                    if (name == null || name.IndexOf("snort", StringComparison.OrdinalIgnoreCase) < 0) continue;
                                    var loc = sk.GetValue("InstallLocation") as string;
                                    if (!string.IsNullOrEmpty(loc)) result.Add(loc);
                                    var icon = sk.GetValue("DisplayIcon") as string;
                                    if (!string.IsNullOrEmpty(icon))
                                    {
                                        var p = icon.Trim('"').Split(',')[0];
                                        try { result.Add(Path.GetDirectoryName(p)); } catch { }
                                    }
                                    var un = sk.GetValue("UninstallString") as string;
                                    if (!string.IsNullOrEmpty(un))
                                    {
                                        var p = un.Trim('"').Split(' ')[0];
                                        try { result.Add(Path.GetDirectoryName(p)); } catch { }
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            return result;
        }

        private static IEnumerable<string> FromPath()
        {
            var result = new List<string>();
            var path = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var p in path.Split(';'))
            {
                if (p.Trim().Length == 0) continue;
                var dir = p.Trim().TrimEnd('\\');
                if (File.Exists(Path.Combine(dir, "snort.exe")))
                {
                    // PATH 里指向 ...\bin，则安装根目录是上一级
                    var parent = Path.GetDirectoryName(dir);
                    if (parent != null) result.Add(parent);
                    result.Add(dir);
                }
            }
            return result;
        }

        private static IEnumerable<string> CommonDirs()
        {
            var list = new List<string>();
            foreach (var root in ReadyDrives())
            {
                list.Add(Path.Combine(root, "Snort"));
                list.Add(Path.Combine(root, "snort"));
                list.Add(Path.Combine(root, "Snort3"));
            }
            list.Add(@"C:\Snort");
            list.Add(@"C:\Program Files\Snort");
            list.Add(@"C:\Program Files (x86)\Snort");
            return list;
        }

        private static IEnumerable<string> ReadyDrives()
        {
            var list = new List<string>();
            try
            {
                foreach (var d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                        if (d.Name.StartsWith("C:", StringComparison.OrdinalIgnoreCase)) continue; // C 盘单独走常见目录
                        list.Add(d.Name);   // 保留 "Z:\" 形式，否则 Path.Combine 会退化成驱动器相对路径
                    }
                    catch { }
                }
            }
            catch { }
            return list;
        }

        // 浅层扫描：限制深度与耗时，避免整盘遍历拖死磁盘
        private void ScanDrive(string root, List<string> found)
        {
            var deadline = DateTime.UtcNow.AddSeconds(12);
            var visited = 0;
            var skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
                "Windows", "ProgramData", "$Recycle.Bin", "System Volume Information",
                "node_modules", "AppData", "Windows.old", "Recovery", "PerfLogs"
            };
            var queue = new Queue<KeyValuePair<string, int>>();
            queue.Enqueue(new KeyValuePair<string, int>(root, 0));
            while (queue.Count > 0)
            {
                if (scanCancel || DateTime.UtcNow > deadline || FoundEnough(found)) return;
                var item = queue.Dequeue();
                var dir = item.Key;
                var depth = item.Value;
                visited++;
                if (visited % 60 == 0) Report("正在扫描 " + dir);
                try
                {
                    if (File.Exists(Path.Combine(dir, "bin\\snort.exe")))
                    {
                        AddDir(new[] { dir }, found);
                        Report("已找到：" + dir);
                    }
                }
                catch { }
                if (depth >= 4) continue;
                try
                {
                    foreach (var sub in Directory.GetDirectories(dir))
                    {
                        var info = new DirectoryInfo(sub);
                        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (skip.Contains(info.Name)) continue;
                        if (info.Name.StartsWith("$")) continue;
                        queue.Enqueue(new KeyValuePair<string, int>(sub, depth + 1));
                    }
                }
                catch { }
            }
        }

        private void ApplyFound(List<string> found, bool interactive)
        {
            var current = (cboSnortDir.Text ?? "").Trim();
            cboSnortDir.Items.Clear();
            var all = new List<string>();
            if (current.Length > 0) all.Add(current);
            foreach (var d in found) if (!all.Any(x => string.Equals(x, d, StringComparison.OrdinalIgnoreCase))) all.Add(d);
            foreach (var d in all) cboSnortDir.Items.Add(d);

            if (found.Count > 0)
            {
                cboSnortDir.Text = found[0];
                ApplySnortDirFromCombo();
                LoadNics();          // 目录确定后补一次网卡枚举
                AttachExistingLog(); // 并尝试载入该目录已有的告警
                RefreshStats();
                lblBar.Text = "共找到 " + found.Count + " 个 Snort 安装（下拉框可切换）";
                if (interactive && found.Count > 1)
                    MessageBox.Show("找到多个 Snort 安装：\n\n" + string.Join("\n", found.ToArray()) +
                        "\n\n已默认选中第一个，可在下拉框中切换。", "检索完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            else
            {
                lblBar.Text = "未自动找到 Snort，请手动选择目录（需包含 bin\\snort.exe）";
                if (interactive)
                    MessageBox.Show("没有在注册表、PATH、常见目录和各磁盘浅层里找到 snort.exe。\n\n" +
                        "请点『选择…』手动指定 Snort 安装目录（里面应有 bin、etc、rules 文件夹）。",
                        "未找到 Snort", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            if (all.Count > 0 && cboSnortDir.Text.Length == 0) cboSnortDir.Text = all[0];
            SaveSettings();
        }

        // 切换安装目录时，自动补配置文件与日志目录
        private void ApplySnortDirFromCombo()
        {
            var dir = (cboSnortDir.Text ?? "").Trim();
            if (dir.Length == 0) return;
            if (!File.Exists(Path.Combine(dir, "bin\\snort.exe"))) return;
            var testConf = Path.Combine(dir, "etc\\test.conf");
            var mainConf = Path.Combine(dir, "etc\\snort.conf");
            var confNow = (txtConf.Text ?? "").Trim();
            if (confNow.Length == 0 || !File.Exists(confNow))
                txtConf.Text = File.Exists(testConf) ? testConf : (File.Exists(mainConf) ? mainConf : txtConf.Text);
            else
            {
                // 配置文件名不变、只是换了安装根目录时，跟着切换
                var confName = Path.GetFileName(confNow);
                var candidate = Path.Combine(dir, "etc\\" + confName);
                if (File.Exists(candidate) && !string.Equals(candidate, confNow, StringComparison.OrdinalIgnoreCase))
                    txtConf.Text = candidate;
            }
            var logNow = (txtLogDir.Text ?? "").Trim();
            if (logNow.Length == 0) txtLogDir.Text = Path.Combine(dir, "log");
            else
            {
                var logRoot = Path.GetDirectoryName(logNow);
                if (logRoot == null || !Directory.Exists(logRoot)) txtLogDir.Text = Path.Combine(dir, "log");
            }
        }

        private void PickSnortDir()
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选择 Snort 安装目录（里面应有 bin、etc、rules 文件夹）";
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    cboSnortDir.Text = dlg.SelectedPath;
                    txtConf.Text = Path.Combine(dlg.SelectedPath, "etc\\test.conf");
                    txtLogDir.Text = Path.Combine(dlg.SelectedPath, "log");
                    LoadNics();
                    SaveSettings();
                }
            }
        }

        private void PickConf()
        {
            using (var dlg = new OpenFileDialog())
            {
                dlg.Filter = "Snort 配置 (*.conf)|*.conf|所有文件 (*.*)|*.*";
                if (dlg.ShowDialog() == DialogResult.OK) txtConf.Text = dlg.FileName;
            }
        }

        private void LoadNics()
        {
            cboNic.Items.Clear();
            var exe = SnortExe;
            if (exe == null)
            {
                lblBar.Text = "未找到 snort.exe，请先选择 Snort 目录";
                return;
            }
            try
            {
                var psi = new ProcessStartInfo(exe, "-W");
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WorkingDirectory = cboSnortDir.Text.Trim();
                using (var p = Process.Start(psi))
                {
                    var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                    p.WaitForExit(15000);
                    var rx = new Regex(@"^\s*(\d+)\s+([0-9A-Fa-f:]{11,17})\s+(\S+)\s+(\\Device\S*)\s+(.+)$", RegexOptions.Multiline);
                    int n = 0;
                    foreach (Match m in rx.Matches(output))
                    {
                        var desc = m.Groups[5].Value.Trim();
                        cboNic.Items.Add(new NicItem { Index = int.Parse(m.Groups[1].Value), Desc = desc, Ip = m.Groups[3].Value });
                        n++;
                    }
                    if (cboNic.Items.Count > 0) SelectNicAfterLoad();
                    lblBar.Text = "已识别 " + n + " 个网卡";
                }
            }
            catch (Exception ex)
            {
                lblBar.Text = "读取网卡失败：" + ex.Message;
            }
        }

        // ---------- 网卡自动选择 ----------
        private static readonly string[] VirtualKeywords = {
            "vmware", "virtualbox", "vbox", "virtual", "hyper-v", "vethernet", "loopback", "npf",
            "tap-", "tap adapter", "tun", "bluetooth", "wan miniport", "teredo", "isatap", "pseudo",
            "kernel debug", "openvpn", "zerotier", "tailscale", "hamachi", "wsl", "wireguard",
            "docker", "vpn", "kaspersky", "nordvpn", "clash"
        };

        private static bool LooksVirtual(string desc)
        {
            if (string.IsNullOrEmpty(desc)) return true;
            var d = desc.ToLowerInvariant();
            foreach (var k in VirtualKeywords)
                if (d.IndexOf(k, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        private void SelectNicAfterLoad()
        {
            // 用户上次手动选过且该编号仍存在，就尊重用户的选择
            if (savedNicIndex >= 0)
            {
                foreach (NicItem it in cboNic.Items)
                    if (it.Index == savedNicIndex) { cboNic.SelectedItem = it; return; }
            }
            AutoSelectNic(false);
        }

        private void AutoSelectNic(bool interactive)
        {
            if (cboNic.Items.Count == 0)
            {
                if (lblBar != null) lblBar.Text = "没有可选网卡，请先确认 Snort 目录后点『刷新网卡』";
                if (interactive)
                    MessageBox.Show("没有可选网卡。\n请先确认 Snort 目录正确，再点『刷新网卡』。", "自动选择网卡",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var items = new List<NicItem>();
            foreach (NicItem it in cboNic.Items) items.Add(it);

            int best = -1;
            string why = "";

            // ① 正在联网、有默认网关、非虚拟的物理网卡，按描述或本机 IP 对应到 snort 编号
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (LooksVirtual(ni.Description)) continue;

                    var props = ni.GetIPProperties();
                    bool hasGw = false;
                    foreach (var gw in props.GatewayAddresses)
                    {
                        if (gw.Address == null) continue;
                        if (gw.Address.Equals(IPAddress.Any) || gw.Address.Equals(IPAddress.IPv6Any)) continue;
                        hasGw = true; break;
                    }
                    if (!hasGw) continue;

                    var nid = ni.Description ?? "";
                    if (nid.Length > 3)
                    {
                        for (int i = 0; i < items.Count; i++)
                            if (items[i].Desc != null && items[i].Desc.IndexOf(nid, StringComparison.OrdinalIgnoreCase) >= 0)
                            { best = i; why = "该网卡有默认网关（" + nid + "）"; break; }
                    }
                    if (best >= 0) break;

                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                        var ip = ua.Address.ToString();
                        for (int i = 0; i < items.Count; i++)
                            if (items[i].Ip == ip) { best = i; why = "该网卡持有本机地址 " + ip; break; }
                        if (best >= 0) break;
                    }
                    if (best >= 0) break;
                }
            }
            catch { }

            // ② 退一步：排除虚拟网卡后取第一个
            if (best < 0)
            {
                for (int i = 0; i < items.Count; i++)
                    if (!LooksVirtual(items[i].Desc)) { best = i; why = "首个非虚拟网卡"; break; }
            }

            // ③ 再退一步：列表第一项
            if (best < 0) { best = 0; why = "列表第一项（未能识别物理网卡）"; }

            cboNic.SelectedIndex = best;
            if (lblBar != null)
                lblBar.Text = "已自动选择网卡 " + items[best].Index + " 号 · " + items[best].Desc + "（判断依据：" + why + "）";
        }

        private class NicItem
        {
            public int Index;
            public string Desc;
            public string Ip;
            public override string ToString()
            {
                return Index + " 号 · " + Desc + (Ip.Length > 0 && Ip.Length < 16 ? "  [" + Ip + "]" : "");
            }
        }

        // ---------- 依赖检测与安装 ----------
        private void CheckDependencies()
        {
            depQueue.Clear();
            try
            {
                foreach (var it in DepScanner.Scan(cboSnortDir.Text.Trim()))
                    if (!it.Installed) depQueue.Enqueue(it);
            }
            catch { }
            ShowNextDep();
        }

        private void ShowNextDep()
        {
            if (depQueue.Count == 0) { pnlDep.Visible = false; return; }
            var it = depQueue.Peek();
            lblDep.Text = it.Name + " 未安装，是否需要现在安装？";
            btnDepInstall.Text = it.CanAutoInstall ? "立即安装" : "查看安装方法";
            pnlDep.Visible = true;
        }

        private void SkipCurrentDep()
        {
            if (depQueue.Count > 0) depQueue.Dequeue();
            ShowNextDep();
        }

        private void InstallCurrentDep()
        {
            if (depQueue.Count == 0) return;
            var it = depQueue.Peek();

            if (it.Key == "npcap") { InstallNpcapFlow(); return; }
            if (it.Key == "snort") { InstallSnortFlow(); return; }
            if (it.Key == "dotnet")
            {
                try { Process.Start("https://dotnet.microsoft.com/download/dotnet-framework/net48"); } catch { }
                SkipCurrentDep();
            }
        }

        private void InstallNpcapFlow()
        {
            pnlDep.Visible = false;
            lblBar.Text = "正在下载 Npcap…";
            var t = new System.Threading.Thread(delegate ()
            {
                string err;
                bool ok = NpcapInstaller.EnsureInstalled(out err, null);
                try
                {
                    BeginInvoke((Action)delegate
                    {
                        lblBar.Text = ok ? "Npcap 安装完成" : "Npcap 安装失败";
                        if (ok) MessageBox.Show("Npcap 安装完成。", "依赖安装", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        else MessageBox.Show(err, "安装失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        CheckDependencies();
                    });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void InstallSnortFlow()
        {
            string target = string.IsNullOrEmpty(cboSnortDir.Text.Trim()) ? @"C:\Snort" : cboSnortDir.Text.Trim();

            int choice;
            using (var dlg = new SnortInstallForm(target))
            {
                dlg.ShowDialog(this);
                choice = dlg.Choice;
            }

            if (choice == 1)
            {
                try { Process.Start("https://www.snort.org/downloads"); } catch { }
                lblBar.Text = "已打开 Snort 下载页";
                return;
            }
            if (choice != 2) return;

            string zip;
            using (var ofd = new OpenFileDialog())
            {
                ofd.Title = "选择 Snort Windows 压缩包";
                ofd.Filter = "压缩包|*.zip|所有文件|*.*";
                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                zip = ofd.FileName;
            }

            lblBar.Text = "正在解压安装 Snort…";
            string err;
            if (!SnortZipInstaller.InstallFromZip(zip, target, out err))
            {
                MessageBox.Show(err, "安装失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                lblBar.Text = "Snort 安装失败";
                return;
            }

            cboSnortDir.Text = target;
            SaveSettings();
            lblBar.Text = "Snort 已安装到 " + target;
            MessageBox.Show("Snort 已安装到 " + target + "。", "安装完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
            CheckDependencies();
        }

        // ---------- 环境自检 ----------
        private void OpenEnvCheck()
        {
            try
            {
                var frm = new EnvCheckForm(cboSnortDir.Text.Trim(), txtConf.Text.Trim());
                frm.ShowDialog(this);

                bool dirChanged = !string.IsNullOrEmpty(frm.FixedSnortDir)
                    && frm.FixedSnortDir != cboSnortDir.Text.Trim();
                if (dirChanged)
                {
                    cboSnortDir.Text = frm.FixedSnortDir;
                }
                if (!string.IsNullOrEmpty(frm.FixedConfPath))
                {
                    txtConf.Text = frm.FixedConfPath;
                }
                SaveSettings();
                if (dirChanged) LoadNics();
                lblBar.Text = dirChanged
                    ? "环境已修复，Snort 目录已切换到无中文入口：" + frm.FixedSnortDir
                    : "环境自检完成";
            }
            catch (Exception ex)
            {
                MessageBox.Show("打开环境自检失败：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ---------- 一键部署（内置原版 Snort） ----------
        private void OpenDeploy(bool ask)
        {
            if (ask)
            {
                var r = MessageBox.Show(
                    "未检测到可用的 Snort。\n\n本程序已内置原版 Snort 2.9.20-WIN64 完整文件，是否需要现在一键部署？",
                    "一键部署", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (r != DialogResult.Yes) return;
            }

            string init = cboSnortDir.Text.Trim();
            if (init.Length == 0) init = @"C:\Snort";

            try
            {
                var frm = new DeployForm(init);
                frm.ShowDialog(this);

                bool changed = false;
                if (!string.IsNullOrEmpty(frm.FixedDir) && frm.FixedDir != cboSnortDir.Text.Trim())
                {
                    cboSnortDir.Text = frm.FixedDir;
                    changed = true;
                }
                if (!string.IsNullOrEmpty(frm.FixedConf) && frm.FixedConf != txtConf.Text.Trim())
                {
                    txtConf.Text = frm.FixedConf;
                    changed = true;
                }
                if (changed || !string.IsNullOrEmpty(frm.FixedDir))
                {
                    if (txtLogDir.Text.Trim().Length == 0)
                        txtLogDir.Text = Path.Combine(cboSnortDir.Text.Trim(), "log");
                    SaveSettings();
                    LoadNics();
                    CheckDependencies();
                    lblBar.Text = "部署完成，Snort 目录：" + cboSnortDir.Text.Trim();
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("打开一键部署失败：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ---------- 启停 ----------
        /// <summary>启动前核对配置与本机环境，不一致时提示并可就地修正</summary>
        private void EnsureConfMatches(string snortExe, string confPath)
        {
            try
            {
                string binDir = Path.GetDirectoryName(snortExe);
                string snortDir = binDir == null ? null : Path.GetDirectoryName(binDir);
                if (string.IsNullOrEmpty(snortDir)) return;

                var issues = ConfRepair.Check(confPath, snortDir);
                if (issues.Count == 0) return;

                var sb = new StringBuilder();
                sb.AppendLine("当前配置与本机环境不一致：");
                sb.AppendLine();
                foreach (var it in issues) sb.AppendLine("· " + it.ToString());
                sb.AppendLine();
                sb.AppendLine("不影响抓包，但会让动态预处理器加载失败或内网/外网方向判定出错。");
                sb.AppendLine("是否现在自动修正？（只改这几行，其余配置与自定义规则不动）");

                var r = MessageBox.Show(sb.ToString(), "配置与环境不一致",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (r != DialogResult.Yes) return;

                string report;
                int n = ConfRepair.Fix(confPath, snortDir, out report);
                lblBar.Text = n > 0 ? ("已修正配置 " + n + " 处") : report;
            }
            catch (Exception ex)
            {
                lblBar.Text = "配置核对失败：" + ex.Message;
            }
        }

        /// <summary>告警日志超过上限时按时间戳归档，返回是否发生了归档</summary>
        private bool RotateLogIfNeeded(string logDir)
        {
            try
            {
                string f = Path.Combine(logDir, "alert.ids");
                if (!File.Exists(f)) return false;

                long max = (long)Math.Max(1, logMaxMB) * 1024L * 1024L;
                var fi = new FileInfo(f);
                if (fi.Length < max) return false;

                // Snort 还在跑时文件被占用，先只提示，等停止后再归档
                if (snortProc != null && !snortProc.HasExited)
                {
                    lblBar.Text = "告警日志已超过 " + logMaxMB + " MB，停止监听后会自动归档";
                    return false;
                }

                string stamp = fi.LastWriteTime.ToString("yyyyMMdd-HHmmss");
                string dst = Path.Combine(logDir, "alert-" + stamp + ".ids");
                int i = 1;
                while (File.Exists(dst))
                    dst = Path.Combine(logDir, "alert-" + stamp + "-" + (i++) + ".ids");

                File.Move(f, dst);
                lblBar.Text = "告警日志已达 " + logMaxMB + " MB，已归档为 " + Path.GetFileName(dst);
                return true;
            }
            catch { return false; }
        }

        private void StartSnort()
        {
            if (snortProc != null && !snortProc.HasExited)
            {
                MessageBox.Show("已经在监听中。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var exe = SnortExe;
            if (exe == null)
            {
                MessageBox.Show("请先选择正确的 Snort 目录（需包含 bin\\snort.exe）。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            var conf = txtConf.Text.Trim();
            if (!File.Exists(conf))
            {
                MessageBox.Show("配置文件不存在：\n" + conf, "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            var nic = cboNic.SelectedItem as NicItem;
            if (nic == null)
            {
                if (cboNic.Items.Count == 0) LoadNics();
                if (cboNic.SelectedItem == null) AutoSelectNic(false);
                nic = cboNic.SelectedItem as NicItem;
            }
            if (nic == null)
            {
                MessageBox.Show("请先选择网卡，若列表为空请点『刷新网卡』。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            var logDir = txtLogDir.Text.Trim();
            try { if (!Directory.Exists(logDir)) Directory.CreateDirectory(logDir); }
            catch { }

            // 换机器 / 换目录 / 换网段后，配置里的绝对路径与网段可能已不匹配，启动前先核对
            EnsureConfMatches(exe, conf);

            // 日志超过上限先归档，避免无限制增长
            RotateLogIfNeeded(logDir);

            alertFile = Path.Combine(logDir, "alert.ids");
            try { if (File.Exists(alertFile)) readOffset = new FileInfo(alertFile).Length; else readOffset = 0; }
            catch { readOffset = 0; }

            var args = string.Format("-c \"{0}\" -i {1} -A fast -v -l \"{2}\"", conf, nic.Index, logDir);
            lock (protoLock) { protoCounts.Clear(); protoTotal = 0; }
            chart.Invalidate();
            lastPpsTotal = 0;
            lastApsCount = alerts.Count;
            lastSampleAt = DateTime.MinValue;
            if (ppsChart != null) { ppsChart.Reset(); ppsChart.Monitoring = true; }
            try
            {
                var psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardError = true;
                psi.RedirectStandardOutput = true;
                psi.StandardOutputEncoding = Encoding.UTF8;
                psi.StandardErrorEncoding = Encoding.UTF8;
                psi.WorkingDirectory = cboSnortDir.Text.Trim();
                psi.EnvironmentVariables["PATH"] = Path.Combine(cboSnortDir.Text.Trim(), "bin") + ";" + Environment.GetEnvironmentVariable("PATH");
                snortErr.Length = 0;
                snortProc = new Process();
                snortProc.StartInfo = psi;
                snortProc.EnableRaisingEvents = true;
                snortProc.OutputDataReceived += Snort_Output;
                snortProc.ErrorDataReceived += Snort_Error;
                snortProc.Exited += Snort_Exited;
                snortProc.Start();
                snortProc.BeginOutputReadLine();
                snortProc.BeginErrorReadLine();
                btnStart.Enabled = false;
                btnStop.Enabled = true;
                lblBar.Text = "监听中 · 网卡 " + nic.Index + " · " + nic.Desc;
                SaveSettings();
            }
            catch (Exception ex)
            {
                MessageBox.Show("启动失败：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // -v 模式每个报文会有一行以协议名开头的明细，用它统计协议占比
        private void Snort_Output(object sender, DataReceivedEventArgs e)
        {
            if (e.Data == null) return;
            var line = e.Data;
            string proto = null;
            if (line.StartsWith("TCP", StringComparison.Ordinal)) proto = "TCP";
            else if (line.StartsWith("UDP", StringComparison.Ordinal)) proto = "UDP";
            else if (line.StartsWith("ICMP", StringComparison.Ordinal)) proto = "ICMP";
            else if (line.Length > 3 && (line.StartsWith("IGMP", StringComparison.Ordinal)
                     || line.StartsWith("GRE", StringComparison.Ordinal)
                     || line.StartsWith("ESP", StringComparison.Ordinal)
                     || line.StartsWith("AH", StringComparison.Ordinal)
                     || line.StartsWith("ARP", StringComparison.Ordinal)
                     || line.StartsWith("IP ", StringComparison.Ordinal)
                     || line.StartsWith("IPv6", StringComparison.Ordinal))) proto = "其他";
            if (proto == null) return;
            lock (protoLock)
            {
                long c;
                protoCounts.TryGetValue(proto, out c);
                protoCounts[proto] = c + 1;
                protoTotal++;
            }
        }

        private void Snort_Error(object sender, DataReceivedEventArgs e)
        {
            if (e.Data == null) return;
            if (snortErr.Length < 4000) snortErr.AppendLine(e.Data);
        }

        private void Snort_Exited(object sender, EventArgs e)
        {
            BeginInvoke((Action)delegate
            {
                string err = snortErr.ToString().Trim();
                btnStart.Enabled = true;
                btnStop.Enabled = false;
                lblBar.Text = "Snort 已退出";
                if (err.Length > 0)
                {
                    MessageBox.Show(SnortErrorZh.Translate(err), "Snort 报错", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                // Snort 已退出，文件不再被占用，超限的日志现在可以归档
                RotateLogIfNeeded(txtLogDir.Text.Trim());
            });
        }

        private void StopSnort()
        {
            try
            {
                if (snortProc != null && !snortProc.HasExited) snortProc.Kill();
            }
            catch { }
            btnStart.Enabled = true;
            btnStop.Enabled = false;
            lblBar.Text = "已停止";
        }

        private void OpenLogDir()
        {
            var dir = txtLogDir.Text.Trim();
            if (Directory.Exists(dir)) Process.Start("explorer.exe", "\"" + dir + "\"");
        }

        // ---------- 读取告警 ----------
        private void Timer_Tick(object sender, EventArgs e)
        {
            long curTotal;
            lock (protoLock) curTotal = protoTotal;
            // 协议占比图：有数据变化就重绘（自带双缓冲，开销很小）
            if (curTotal > 0) { chart.Total = curTotal; chart.Invalidate(); }
            SampleRate(curTotal);
            if (alertFile == null || !File.Exists(alertFile)) return;
            try
            {
                var len = new FileInfo(alertFile).Length;
                if (len <= readOffset) return;
                using (var fs = new FileStream(alertFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    fs.Seek(readOffset, SeekOrigin.Begin);
                    var buf = new byte[len - readOffset];
                    int read = fs.Read(buf, 0, buf.Length);
                    readOffset += read;
                    var text = Encoding.UTF8.GetString(buf, 0, read);
                    var lines = text.Split('\n');
                    foreach (var line in lines)
                    {
                        var a = ParseLine(line);
                        if (a != null) AddAlert(a);
                    }
                }
            }
            catch { }
        }

        /// <summary>每秒采样一次：报文速率取 snort -v 输出的累计报文差，告警速率取列表增量</summary>
        private void SampleRate(long curTotal)
        {
            var now = DateTime.Now;
            double secs = (lastSampleAt == DateTime.MinValue) ? 1.0 : (now - lastSampleAt).TotalSeconds;
            if (secs < 0.2) secs = 0.2;

            bool running = snortProc != null && !snortProc.HasExited;
            double pkt = 0, alm = 0;
            if (running)
            {
                long dp = curTotal - lastPpsTotal;
                if (dp > 0) pkt = dp / secs;
                int da = alerts.Count - lastApsCount;
                if (da > 0) alm = da / secs;
            }
            lastPpsTotal = curTotal;
            lastApsCount = alerts.Count;
            lastSampleAt = now;
            if (ppsChart != null)
            {
                ppsChart.Monitoring = running;
                ppsChart.Push(pkt, alm);
            }
        }

        /// <summary>从 "1.2.3.4:80" / "[::1]:443" 这类端点串里取端口，取不到返回 0</summary>
        private static int PortOf(string endpoint)
        {
            if (string.IsNullOrEmpty(endpoint)) return 0;
            int i = endpoint.LastIndexOf(':');
            if (i < 0 || i == endpoint.Length - 1) return 0;
            int p;
            return int.TryParse(endpoint.Substring(i + 1), out p) ? p : 0;
        }

        private static readonly Regex AlertRx = new Regex(
            @"^(\d\d/\d\d-\d\d:\d\d:\d\d\.\d+)\s+\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.*?)\s+\[\*\*\]\s+\[Priority:\s*(\d+)\]\s+\{(\w+)\}\s+(\S+)\s+->\s+(\S+)",
            RegexOptions.Compiled);

        internal static Alert ParseLine(string line)
        {
            if (line == null) return null;
            var m = AlertRx.Match(line.Trim());
            if (!m.Success) return null;
            var a = new Alert();
            a.Time = m.Groups[1].Value;
            a.Priority = int.Parse(m.Groups[6].Value);
            a.Sid = m.Groups[3].Value;
            a.Rev = m.Groups[4].Value;
            a.Msg = m.Groups[5].Value.Trim();
            a.Proto = m.Groups[7].Value;
            a.Src = m.Groups[8].Value;
            a.Dst = m.Groups[9].Value;
            a.Raw = line.Trim();
            a.Explain = Translate(a.Msg);
            return a;
        }

        private static string Translate(string msg)
        {
            var best = "";
            var bestLen = 0;
            foreach (var kv in PhraseMap)
            {
                if (msg.IndexOf(kv.Key, StringComparison.OrdinalIgnoreCase) >= 0 && kv.Key.Length > bestLen)
                {
                    best = kv.Value;
                    bestLen = kv.Key.Length;
                }
            }
            if (best == "ICMP 协议" && msg.IndexOf("ping", StringComparison.OrdinalIgnoreCase) >= 0) best = "检测到 ICMP Ping 探测";
            return best;
        }

        private void AddAlert(Alert a)
        {
            alerts.Add(a);
            var level = a.Priority <= 1 ? "高" : (a.Priority == 2 ? "中" : "低");
            var idx = grid.Rows.Add(a.Time, level, a.Sid, a.Msg, a.Explain, a.Proto, a.Src, a.Dst);
            var row = grid.Rows[idx];
            if (a.Priority <= 1) row.DefaultCellStyle.BackColor = Color.FromArgb(253, 232, 232);
            else if (a.Priority == 2) row.DefaultCellStyle.BackColor = Color.FromArgb(255, 247, 226);
            else row.DefaultCellStyle.ForeColor = Color.FromArgb(90, 96, 105);
            if (grid.Rows.Count > 0) grid.FirstDisplayedScrollingRowIndex = grid.Rows.Count - 1;
            RefreshStats();
        }

        private void RefreshStats()
        {
            int hi = 0, mid = 0, low = 0;
            var srcCount = new Dictionary<string, int>();
            var ruleCount = new Dictionary<string, int>();
            portCounts.Clear();
            foreach (var a in alerts)
            {
                if (a.Priority <= 1) hi++; else if (a.Priority == 2) mid++; else low++;
                var s = a.Src.Contains(":") ? a.Src.Substring(0, a.Src.LastIndexOf(':')) : a.Src;
                if (!srcCount.ContainsKey(s)) srcCount[s] = 0;
                srcCount[s]++;
                if (!ruleCount.ContainsKey(a.Msg)) ruleCount[a.Msg] = 0;
                ruleCount[a.Msg]++;
                int dp = PortOf(a.Dst);
                if (dp > 0)
                {
                    int pc;
                    portCounts.TryGetValue(dp, out pc);
                    portCounts[dp] = pc + 1;
                }
            }
            var sb = new StringBuilder();
            sb.AppendLine("告警总数 " + alerts.Count + "（高 " + hi + " / 中 " + mid + " / 低 " + low + "）");
            sb.AppendLine("【源地址 TOP3】");
            foreach (var kv in srcCount.OrderByDescending(k => k.Value).Take(3))
                sb.AppendLine("  " + kv.Key + "  —  " + kv.Value + " 次");
            if (srcCount.Count == 0) sb.AppendLine("  （暂无）");
            sb.AppendLine("【规则 TOP3】");
            foreach (var kv in ruleCount.OrderByDescending(k => k.Value).Take(3))
                sb.AppendLine("  " + kv.Value + " 次  " + kv.Key);
            if (ruleCount.Count == 0) sb.AppendLine("  （暂无）");
            lblStats.Text = sb.ToString();
            if (topPorts != null) topPorts.Invalidate();
            if (alerts.Count != lastCount)
            {
                lastCount = alerts.Count;
                lblBar.Text = "已读取告警 " + alerts.Count + " 条" + (snortProc != null && !snortProc.HasExited ? " · 监听中" : "");
            }
        }

        private void ClearAlerts()
        {
            alerts.Clear();
            grid.Rows.Clear();
            lastCount = 0;
            portCounts.Clear();
            lastApsCount = 0;
            if (ppsChart != null) ppsChart.Reset();
            if (alertFile != null && File.Exists(alertFile))
            {
                try { readOffset = new FileInfo(alertFile).Length; } catch { }
            }
            RefreshStats();
            lblBar.Text = "列表已清空（日志文件不会被改动）";
        }

        private void Grid_CellDoubleClick(object sender, DataGridViewCellEventArgs e)
        {
            if (e.RowIndex < 0 || e.RowIndex >= alerts.Count) return;
            ShowRaw();
        }

        private Alert CurrentAlert()
        {
            if (grid.CurrentRow == null) return null;
            var i = grid.CurrentRow.Index;
            return (i >= 0 && i < alerts.Count) ? alerts[i] : null;
        }

        private void ShowRaw()
        {
            var a = CurrentAlert();
            if (a == null) return;
            var sb = new StringBuilder();
            sb.AppendLine("时间：" + a.Time);
            sb.AppendLine("级别：" + (a.Priority <= 1 ? "高" : a.Priority == 2 ? "中" : "低") + "（Priority " + a.Priority + "）");
            sb.AppendLine("规则：SID " + a.Sid + "  Rev " + a.Rev);
            sb.AppendLine("消息：" + a.Msg);
            sb.AppendLine("中文：" + (a.Explain.Length > 0 ? a.Explain : "（未收录，建议查阅规则说明）"));
            sb.AppendLine("协议：" + a.Proto);
            sb.AppendLine("源：" + a.Src);
            sb.AppendLine("目标：" + a.Dst);
            sb.AppendLine();
            sb.AppendLine("原始行：");
            sb.AppendLine(a.Raw);
            MessageBox.Show(sb.ToString(), "告警详情", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // ---------- 溯源分析（本机取证 + DNS 反查，不做主动探测） ----------
        private void TraceAlert()
        {
            var a = CurrentAlert();
            if (a == null)
            {
                MessageBox.Show("请先在列表里选中一条告警。", "溯源分析", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            Cursor = Cursors.WaitCursor;
            string report;
            try { report = BuildTraceReport(a); }
            catch (Exception ex) { report = "溯源过程中出错：" + ex.Message; }
            finally { Cursor = Cursors.Default; }
            ShowTraceWindow(a, report);
        }

        private static void SplitEndpoint(string ep, out string host, out int port)
        {
            host = (ep == null ? "" : ep.Trim());
            port = -1;
            if (host.Length == 0) return;
            if (host.StartsWith("["))
            {
                int rb = host.IndexOf(']');
                if (rb > 0)
                {
                    var h = host.Substring(1, rb - 1);
                    var rest = host.Substring(rb + 1);
                    if (rest.StartsWith(":"))
                    {
                        int p;
                        if (int.TryParse(rest.Substring(1), out p)) port = p;
                    }
                    host = h;
                    return;
                }
            }
            int idx = host.LastIndexOf(':');
            if (idx > 0 && host.IndexOf(':') == idx)
            {
                int p;
                if (int.TryParse(host.Substring(idx + 1), out p)) { port = p; host = host.Substring(0, idx); }
            }
        }

        private static List<string> LocalIPv4()
        {
            var list = new List<string>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                            list.Add(ua.Address.ToString());
                }
            }
            catch { }
            list.Add("127.0.0.1");
            return list;
        }

        private static string WhichNic(string ip)
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                            && ua.Address.ToString() == ip)
                            return ni.Description + "（" + ni.OperationalStatus + "）";
                }
            }
            catch { }
            return "";
        }

        private static string ClassifyIp(string ip)
        {
            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr)) return "无法解析的地址";
            var b = addr.GetAddressBytes();
            if (b.Length == 4)
            {
                if (b[0] == 10) return "私有地址（内网 10.0.0.0/8）";
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return "私有地址（内网 172.16.0.0/12）";
                if (b[0] == 192 && b[1] == 168) return "私有地址（内网 192.168.0.0/16）";
                if (b[0] == 169 && b[1] == 254) return "链路本地地址（169.254/16，通常表示没拿到 DHCP）";
                if (b[0] == 127) return "本机回环";
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return "运营商级 NAT 地址（100.64.0.0/10）";
                if (b[0] >= 224) return "组播 / 保留地址";
                if (b[0] == 0) return "未指定地址";
            }
            else if (b.Length == 16)
            {
                if (addr.IsIPv6LinkLocal) return "IPv6 链路本地地址";
                if (addr.IsIPv6SiteLocal) return "IPv6 私有地址";
                return "IPv6 公网地址";
            }
            return "公网地址";
        }

        private static List<string[]> NetstatTable()
        {
            var rows = new List<string[]>();
            try
            {
                var psi = new ProcessStartInfo("netstat.exe", "-ano");
                psi.RedirectStandardOutput = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (var p = Process.Start(psi))
                {
                    var text = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(8000)) { try { p.Kill(); } catch { } }
                    foreach (var raw in text.Split('\n'))
                    {
                        var parts = raw.Trim().Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 4 && (parts[0] == "TCP" || parts[0] == "UDP")) rows.Add(parts);
                    }
                }
            }
            catch { }
            return rows;
        }

        private static string DescribeProcess(int pid, string label)
        {
            var sb = new StringBuilder();
            sb.Append("命中连接：").Append(label).Append("\r\n");
            try
            {
                var p = Process.GetProcessById(pid);
                sb.Append("进程：").Append(p.ProcessName).Append("（PID ").Append(pid).Append("）\r\n");
                string path = "";
                try { path = p.MainModule.FileName; } catch { }
                if (path.Length > 0)
                {
                    sb.Append("路径：").Append(path).Append("\r\n");
                    try
                    {
                        var fvi = FileVersionInfo.GetVersionInfo(path);
                        var vendor = (fvi.CompanyName == null ? "" : fvi.CompanyName).Trim();
                        var what = (fvi.FileDescription == null ? "" : fvi.FileDescription).Trim();
                        if (what.Length == 0) what = (fvi.ProductName == null ? "" : fvi.ProductName).Trim();
                        if (vendor.Length > 0 || what.Length > 0)
                            sb.Append("厂商：").Append(vendor).Append(vendor.Length > 0 && what.Length > 0 ? " / " : "").Append(what).Append("\r\n");
                    }
                    catch { }
                }
                else
                {
                    sb.Append("路径：（非管理员权限读不到其他进程的路径，可在管理员模式下重试）\r\n");
                }
                try { sb.Append("启动时间：").Append(p.StartTime.ToString("yyyy-MM-dd HH:mm:ss")).Append("\r\n"); }
                catch { }
            }
            catch (ArgumentException)
            {
                sb.Append("进程：PID ").Append(pid).Append(" 已退出（连接信息可能是残留项）\r\n");
            }
            catch (Exception ex)
            {
                sb.Append("进程：PID ").Append(pid).Append(" 读取失败 —— ").Append(ex.Message).Append("\r\n");
            }
            return sb.ToString();
        }

        private static string FindOwner(List<string[]> table, int port, string localIp)
        {
            if (port <= 0) return "";
            string fallback = null;
            foreach (var parts in table)
            {
                var proto = parts[0];
                var local = parts[1];
                string pidStr;
                string st = "";
                if (proto == "TCP")
                {
                    if (parts.Length < 5) continue;
                    st = parts[3];
                    pidStr = parts[4];
                }
                else
                {
                    if (parts.Length < 4) continue;
                    pidStr = parts[3];
                }
                string lh;
                int lp;
                SplitEndpoint(local, out lh, out lp);
                if (lp != port) continue;
                if (!(lh == localIp || lh == "0.0.0.0" || lh == "::" || lh == "[::]")) continue;
                int pid;
                if (!int.TryParse(pidStr, out pid)) continue;
                var label = proto + " " + local + (st.Length > 0 ? " · " + st : "");
                if (proto == "UDP" || st == "ESTABLISHED" || st == "SYN_SENT")
                    return DescribeProcess(pid, label);
                if (fallback == null) fallback = DescribeProcess(pid, label);
            }
            return fallback == null ? "" : fallback;
        }

        private static string ReverseDns(string ip)
        {
            try
            {
                IPAddress addr;
                if (!IPAddress.TryParse(ip, out addr)) return "（地址无法解析，跳过反查）";
                var task = System.Threading.Tasks.Task.Factory.StartNew(delegate
                {
                    try { return Dns.GetHostEntry(addr).HostName; }
                    catch { return ""; }
                });
                if (task.Wait(4000))
                {
                    var h = task.Result;
                    if (h != null && h.Length > 0 && h != ip) return h;
                }
                return "（无 PTR 记录 / 查询超时）";
            }
            catch { return "（反查失败）"; }
        }

        private static string ArpLookup(string ip)
        {
            try
            {
                var psi = new ProcessStartInfo("arp.exe", "-a");
                psi.RedirectStandardOutput = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (var p = Process.Start(psi))
                {
                    var text = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(6000)) { try { p.Kill(); } catch { } }
                    foreach (var raw in text.Split('\n'))
                    {
                        var line = raw.Trim();
                        if (line.StartsWith(ip + " ") || line.StartsWith(ip + "\t"))
                        {
                            var parts = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                            if (parts.Length >= 2) return parts[1];
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        internal static string BuildTraceReport(Alert a)
        {
            var sb = new StringBuilder();
            string srcHost, dstHost;
            int srcPort, dstPort;
            SplitEndpoint(a.Src, out srcHost, out srcPort);
            SplitEndpoint(a.Dst, out dstHost, out dstPort);

            var locals = LocalIPv4();
            bool srcLocal = locals.Contains(srcHost);
            bool dstLocal = locals.Contains(dstHost);

            sb.Append("========== 告警 ==========\r\n");
            sb.Append("时间　：").Append(a.Time).Append("\r\n");
            sb.Append("级别　：").Append(a.Priority <= 1 ? "高" : (a.Priority == 2 ? "中" : "低")).Append("\r\n");
            sb.Append("规则　：SID ").Append(a.Sid).Append("  Rev ").Append(a.Rev).Append("\r\n");
            sb.Append("消息　：").Append(a.Msg).Append("\r\n");
            sb.Append("中文　：").Append(a.Explain.Length > 0 ? a.Explain : "（词表未收录）").Append("\r\n");
            sb.Append("协议　：").Append(a.Proto).Append("\r\n");
            sb.Append("五元组：").Append(a.Src).Append("  ->  ").Append(a.Dst).Append("\r\n\r\n");

            sb.Append("========== 方向判定 ==========\r\n");
            string dir;
            if (srcLocal && dstLocal) dir = "本机内部（本机两个地址之间，通常是虚拟网卡 / 回环 / 本机服务互访）";
            else if (srcLocal) dir = "出站：由本机发起，目标是外部";
            else if (dstLocal) dir = "入站：外部发起，目标是本机";
            else dir = "转发 / 混杂：两端都不是本机地址（可能是混杂模式抓到的同网段流量）";
            sb.Append("方向　：").Append(dir).Append("\r\n");
            sb.Append("源　　：").Append(srcHost).Append(srcPort > 0 ? ":" + srcPort : "")
              .Append(srcLocal ? "（本机）" : "").Append("\r\n");
            if (srcLocal)
            {
                var nic = WhichNic(srcHost);
                if (nic.Length > 0) sb.Append("　　　　网卡：").Append(nic).Append("\r\n");
            }
            sb.Append("目标　：").Append(dstHost).Append(dstPort > 0 ? ":" + dstPort : "")
              .Append(dstLocal ? "（本机）" : "").Append("\r\n");
            if (dstLocal)
            {
                var nic = WhichNic(dstHost);
                if (nic.Length > 0) sb.Append("　　　　网卡：").Append(nic).Append("\r\n");
            }
            sb.Append("\r\n");

            sb.Append("========== 本机进程定位 ==========\r\n");
            int probePort = -1;
            string probeIp = "";
            if (srcLocal && srcPort > 0) { probePort = srcPort; probeIp = srcHost; }
            else if (dstLocal && dstPort > 0) { probePort = dstPort; probeIp = dstHost; }
            if (probePort <= 0)
            {
                if (a.Proto == "ICMP")
                {
                    sb.Append("端口信息：ICMP 没有端口。Ping 用的是 ICMP Echo（type 8 发起 / type 0 应答），\r\n");
                    sb.Append("　　　　　不是 TCP/UDP 的端口，所以这里「查不到端口」是协议决定的，不是数据丢了。\r\n");
                    int itype = IcmpTypeInRaw(a.Raw);
                    if (itype >= 0) sb.Append("ICMP 类型：type ").Append(itype).Append(" · ").Append(IcmpTypeName(itype)).Append("\r\n");
                    else if (dstLocal && !srcLocal) sb.Append("ICMP 推断：入站 Echo 请求 —— 对方在 ping 本机\r\n");
                    else if (srcLocal && !dstLocal) sb.Append("ICMP 推断：出站 Echo 请求 —— 本机在 ping 对方\r\n");
                    else sb.Append("ICMP 推断：本机两个地址之间的 ICMP（多由虚拟网卡转发）\r\n");
                    sb.Append("进程提示：ICMP 没有端口，无法用连接表关联到进程，只能按方向与时间判断。\r\n");
                }
                else
                {
                    sb.Append("本次告警不带端口（ICMP 等），无法用连接表关联到进程，只能按下面「经验判断」参考。\r\n");
                }
            }
            else
            {
                sb.Append("查询端口：").Append(probePort).Append("（").Append(probeIp).Append("）\r\n");
                var table = NetstatTable();
                var owner = FindOwner(table, probePort, probeIp);
                if (owner.Length > 0) sb.Append(owner);
                else sb.Append("未在连接表中找到该端口的进程：连接已断开，或该流量来自其他主机 / 混杂模式抓包。\r\n");
            }
            sb.Append("\r\n");

            sb.Append("========== 对端信息 ==========\r\n");
            string peer = srcLocal ? dstHost : srcHost;
            sb.Append("对端地址：").Append(peer).Append("\r\n");
            sb.Append("地址性质：").Append(ClassifyIp(peer)).Append("\r\n");
            bool peerIsPrivate = peer.StartsWith("10.") || peer.StartsWith("192.168.") || peer.StartsWith("127.")
                || peer.StartsWith("169.254.") || (peer.StartsWith("172.") && peer.Length > 6
                && peer.Substring(4, 2).CompareTo("16") >= 0 && peer.Substring(4, 2).CompareTo("32") < 0
                && (peer.Length > 6 && peer[6] == '.'));
            if (!srcLocal && !dstLocal)
                sb.Append("备注　　：两端均非本机，对端取源地址。\r\n");
            if (peerIsPrivate)
            {
                sb.Append("反向解析：（内网地址不做 PTR 查询）\r\n");
                var mac = ArpLookup(peer);
                sb.Append("局域网 MAC：").Append(mac.Length > 0 ? mac : "（ARP 表中没有，可能不在同一网段或已超时）").Append("\r\n");
            }
            else
            {
                var ptr = ReverseDns(peer);
                sb.Append("反向解析：").Append(ptr).Append("\r\n");
            }
            sb.Append("\r\n");

            int peerPort = srcLocal ? dstPort : srcPort;
            int localPort = srcLocal ? srcPort : dstPort;
            sb.Append(BuildDeviceSection(peer, peerIsPrivate, peerPort, localPort, srcLocal, srcLocal ? srcHost : dstHost));

            sb.Append("========== 结论与建议 ==========\r\n");
            if (srcLocal && !dstLocal)
            {
                sb.Append("· 这是本机主动发起的流量。告警多半由本机某个软件的探测 / 扫描 / 心跳行为触发，\r\n");
                sb.Append("  先看上面的进程信息；不认识那个进程就结束它并做一次杀毒扫描。\r\n");
                if (peerIsPrivate)
                    sb.Append("· 对端在局域网内（常见为路由器 / 网关 / 同网段设备），这类互通通常是正常的。\r\n");
            }
            else if (dstLocal && !srcLocal)
            {
                if (peerIsPrivate)
                {
                    sb.Append("· 对方在同局域网内（上方的 MAC 就是它）。这类通信多是网关探测、局域网设备互访，\r\n");
                    sb.Append("  通常无需处理；若同一个 MAC 高频、大流量地打过来，再到网关上看是谁。\r\n");
                }
                else
                {
                    sb.Append("· 这是来自公网的外部访问。若你并没有对外提供服务，属于扫描或探测行为，\r\n");
                    sb.Append("  可记录该地址并考虑在防火墙临时封禁。\r\n");
                }
            }
            else if (srcLocal && dstLocal)
            {
                sb.Append("· 两端都是本机地址，通常是虚拟网卡、回环或本机服务互相访问，\r\n");
                sb.Append("  如果没装虚拟机 / 没有本机服务在跑，才需要进一步排查。\r\n");
            }
            else
            {
                sb.Append("· 两端都不是本机，说明网卡处于混杂模式，抓到了同一广播域内其他设备之间的流量。\r\n");
                sb.Append("  这本身不是本机被攻击，但意味着你的网卡能看到别人的通信，请确认授权范围。\r\n");
            }
            sb.Append("· 反向追踪到此为止：本工具只做本机连接表关联与 DNS 反查，不会向对端发起任何探测或扫描。\r\n");
            sb.Append("\r\n线索时间：").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))
              .Append("　采集程序版本：v1.5.1\r\n");
            return sb.ToString();
        }

        // ---------- 设备识别 ----------
        private static readonly Dictionary<int, string> PortNames = new Dictionary<int, string>
        {
            {20, "FTP 数据传输"}, {21, "FTP 文件传输"}, {22, "SSH 远程登录"}, {23, "Telnet 明文登录"},
            {25, "SMTP 邮件发送"}, {53, "DNS 域名查询"}, {67, "DHCP 服务端"}, {68, "DHCP 客户端"},
            {69, "TFTP"}, {80, "HTTP 网页"}, {110, "POP3 收信"}, {123, "NTP 时间同步"},
            {135, "Windows RPC"}, {137, "NetBIOS 名称"}, {139, "Windows 文件共享"}, {143, "IMAP 收信"},
            {161, "SNMP 网管（网络设备）"}, {389, "LDAP 目录"}, {443, "HTTPS 加密网页"},
            {445, "SMB 文件共享（Windows）"}, {465, "SMTPS 加密邮件"}, {500, "IPSec / IKE"},
            {514, "Syslog 日志"}, {515, "LPD 打印"}, {554, "RTSP 视频流（摄像头）"}, {587, "邮件提交"},
            {631, "IPP 打印"}, {636, "LDAPS"}, {873, "rsync 同步"}, {993, "IMAPS"}, {995, "POP3S"},
            {1080, "SOCKS 代理"}, {1433, "SQL Server 数据库"}, {1521, "Oracle 数据库"},
            {1723, "PPTP VPN"}, {1883, "MQTT 物联网消息"}, {1900, "UPnP 设备发现"},
            {2049, "NFS 文件共享"}, {2375, "Docker 未加密管理接口"}, {2376, "Docker 管理接口"},
            {3306, "MySQL 数据库"}, {3389, "RDP 远程桌面（Windows）"}, {5060, "SIP 网络电话"},
            {5353, "mDNS 局域网发现"}, {5432, "PostgreSQL 数据库"}, {5555, "ADB 安卓调试（高风险）"},
            {5900, "VNC 远程桌面"}, {5985, "WinRM 远程管理"}, {6379, "Redis 数据库"},
            {7547, "TR-069 光猫/路由远程管理"}, {8000, "常见管理后台"}, {8080, "HTTP 代理/后台"},
            {8443, "HTTPS 备用端口"}, {8554, "RTSP 视频流"}, {8888, "常见管理后台"},
            {9100, "RAW 打印（打印机）"}, {9200, "Elasticsearch"}, {11211, "Memcached"},
            {27017, "MongoDB 数据库"}, {62078, "iPhone / iPad 同步服务"}, {5038, "Asterisk 管理"}
        };

        private static string PortName(int port)
        {
            string v;
            return PortNames.TryGetValue(port, out v) ? v : "";
        }

        private static string FormatMac(string hex)
        {
            if (string.IsNullOrEmpty(hex)) return "";
            var s = hex.Replace("-", "").Replace(":", "").Replace(".", "").Trim().ToUpperInvariant();
            if (s.Length < 12) return hex;
            return s.Substring(0, 2) + "-" + s.Substring(2, 2) + "-" + s.Substring(4, 2) + "-"
                 + s.Substring(6, 2) + "-" + s.Substring(8, 2) + "-" + s.Substring(10, 2);
        }

        private static string DefaultGateway()
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var gw in ni.GetIPProperties().GatewayAddresses)
                    {
                        if (gw.Address == null) continue;
                        if (gw.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                        if (gw.Address.Equals(IPAddress.Any)) continue;
                        return gw.Address.ToString();
                    }
                }
            }
            catch { }
            return "";
        }

        private static string LocalMacOfIp(string ip)
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                            && ua.Address.ToString() == ip)
                            return FormatMac(ni.GetPhysicalAddress().ToString());
                }
            }
            catch { }
            return "";
        }

        private static string GuessDeviceByPort(int port, string vendorHint, string kindHint)
        {
            var kind = kindHint == null ? "" : kindHint;
            if (port == 62078) return "苹果移动设备（iPhone / iPad）";
            if (port == 5555) return "安卓设备（ADB 调试口已开放，建议关闭）";
            if (port == 3389 || port == 445 || port == 139 || port == 5985) return "Windows 主机 / 文件服务器";
            if (port == 22 && kind.IndexOf("网络", StringComparison.Ordinal) >= 0) return "Linux 服务器或网络设备管理口";
            if (port == 22) return "Linux / Unix 主机（SSH 开放）";
            if (port == 23) return "老式网络设备或 IoT（Telnet 明文管理）";
            if (port == 554 || port == 8554) return "网络摄像头 / NVR";
            if (port == 9100 || port == 631 || port == 515) return "打印机";
            if (port == 161) return "交换机 / 路由器等网络设备（SNMP）";
            if (port == 7547) return "运营商光猫 / 路由器（TR-069 远程管理）";
            if (port == 80 || port == 443 || port == 8080 || port == 8443 || port == 8000 || port == 8888)
                return "Web 服务器或带管理页面的设备";
            if (port == 3306 || port == 5432 || port == 1433 || port == 6379 || port == 27017 || port == 9200 || port == 11211)
                return "数据库 / 缓存服务器（若对外网开放需立刻排查）";
            return "";
        }

        private static string BuildDeviceSection(string peerIp, bool peerIsPrivate, int peerPort, int localPort, bool srcLocal, string localIp)
        {
            var sb = new StringBuilder();
            var gw = DefaultGateway();
            var gwMac = gw.Length > 0 ? FormatMac(ArpLookup(gw)) : "";
            var peerMac = peerIsPrivate ? FormatMac(ArpLookup(peerIp)) : "";

            string vendor = "";
            string kind = "";
            bool ouiHit = peerMac.Length > 0 && OuiDb.TryLookup(peerMac, out vendor, out kind);

            sb.Append("========== 设备识别 ==========\r\n");
            sb.Append("对端地址：").Append(peerIp).Append("\r\n");
            if (!peerIsPrivate)
            {
                sb.Append("MAC 地址：（公网对端拿不到 MAC，设备类型无法从工厂前缀判断）\r\n");
                var guess = GuessDeviceByPort(peerPort, null, null);
                if (guess.Length > 0) sb.Append("设备推测：").Append(guess).Append("\r\n");
                else sb.Append("设备推测：无法判断（公网地址，仅知对端在提供服务）\r\n");
            }
            else
            {
                sb.Append("对端 MAC：").Append(peerMac.Length > 0 ? peerMac : "（ARP 表中没有，通常意味着不在同一广播域）").Append("\r\n");
                if (peerMac.Length > 0)
                {
                    if (ouiHit) sb.Append("MAC 厂商：").Append(vendor).Append("（").Append(kind).Append("）\r\n");
                    else if (peerMac.StartsWith("02-42"))
                        sb.Append("MAC 厂商：Docker 容器虚拟网卡（02:42 前缀）\r\n");
                    else if (peerMac.StartsWith("52-54-00"))
                        sb.Append("MAC 厂商：QEMU / KVM 虚拟机网卡（52:54:00 前缀）\r\n");
                    else if (peerMac.StartsWith("02") || peerMac.StartsWith("06") || peerMac.StartsWith("0A") || peerMac.StartsWith("0E"))
                    {
                        string alt = null;
                        try
                        {
                            int b0 = Convert.ToInt32(peerMac.Substring(0, 2), 16) & 0xFC;
                            alt = b0.ToString("X2") + peerMac.Substring(3, 2) + peerMac.Substring(6, 2);
                        }
                        catch { }
                        string v3 = "";
                        string k3 = "";
                        if (alt != null && OuiDb.TryLookup(alt, out v3, out k3))
                            sb.Append("MAC 厂商：").Append(v3).Append("（").Append(k3).Append("，本地管理地址，多为虚拟机/容器改写）\r\n");
                        else
                            sb.Append("MAC 厂商：本机软件生成的虚拟地址（第二位为 2/6/A/E，非真实网卡）\r\n");
                    }
                    else sb.Append("MAC 厂商：未收录该前缀（可把完整 OUI 写入 exe 同目录 oui.txt 扩充）\r\n");
                }
                var isGw = gw.Length > 0 && peerIp == gw;
                var sameGwMac = gwMac.Length > 0 && peerMac.Length > 0 && gwMac == peerMac;
                var peerIsSelfNic = LocalMacOfIp(peerIp).Length > 0;
                if (isGw)
                    sb.Append("角色判定：这就是本机的默认网关（").Append(gw).Append("），即路由器 / 光猫\r\n");
                else if (sameGwMac)
                {
                    sb.Append("角色判定：对端 MAC 与默认网关一致（").Append(gw).Append("）——说明这条流量经过了 NAT / 路由转发，\r\n");
                    sb.Append("　　　　　上面这个 MAC 是最后一跳设备（网关）的，不代表真实来源，请以 IP 判断\r\n");
                }
                if (peerIsSelfNic)
                {
                    sb.Append("特别说明：该地址属于本机另一块网卡（VMware / VirtualBox 等虚拟网卡常见，\r\n");
                    sb.Append("　　　　　NAT 模式下虚拟机的流量会被改写成宿主机地址，此时 MAC 是虚拟网卡，\r\n");
                    sb.Append("　　　　　不能代表外部主机；想看真实 MAC 请改用桥接模式\r\n");
                }

                var guess2 = GuessDeviceByPort(peerPort, null, ouiHit ? kind : null);
                if (guess2.Length > 0) sb.Append("设备推测：").Append(guess2).Append("\r\n");
                else if (ouiHit && !isGw && !sameGwMac) sb.Append("设备推测：").Append(vendor).Append(" 出品的").Append(kind).Append("\r\n");
            }

            if (peerPort > 0)
            {
                var pn = PortName(peerPort);
                sb.Append("对端端口：").Append(peerPort).Append(pn.Length > 0 ? " · " + pn : "（未收录的端口）").Append("\r\n");
            }
            if (localPort > 0 && srcLocal)
            {
                var pnl = PortName(localPort);
                if (pnl.Length > 0) sb.Append("本机端口：").Append(localPort).Append("（").Append(pnl).Append("）\r\n");
            }

            var selfMac = LocalMacOfIp(localIp);
            if (selfMac.Length > 0)
            {
                string v2, k2;
                sb.Append("本机网卡 MAC：").Append(selfMac);
                if (OuiDb.TryLookup(selfMac, out v2, out k2)) sb.Append("（").Append(v2).Append("）");
                sb.Append("\r\n");
            }
            sb.Append("设备库：内置 ").Append(OuiDb.Count.ToString("N0")).Append(" 条厂商前缀（源自 IEEE OUI 官方库，已筛热门设备）\r\n");
            sb.Append("\r\n");
            return sb.ToString();
        }

        private static int IcmpTypeInRaw(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return -1;
            var m = Regex.Match(raw, @"itype:\s*(\d+)");
            if (m.Success)
            {
                int v;
                if (int.TryParse(m.Groups[1].Value, out v)) return v;
            }
            return -1;
        }

        private static string IcmpTypeName(int t)
        {
            switch (t)
            {
                case 0: return "Echo 应答（Ping 回包）";
                case 3: return "目的不可达";
                case 5: return "重定向";
                case 8: return "Echo 请求（Ping 发起）";
                case 11: return "超时（traceroute 常见）";
                case 13: return "时间戳请求";
                case 14: return "时间戳应答";
                default: return "其他 ICMP 类型";
            }
        }

        private void ShowTraceWindow(Alert a, string text)
        {
            using (var f = new Form())
            {
                f.Text = "溯源分析 · SID " + a.Sid;
                f.Width = 880;
                f.Height = 880;
                f.MinimumSize = new Size(560, 400);
                f.StartPosition = FormStartPosition.CenterParent;
                f.Font = new Font("微软雅黑", 9F);
                f.ShowInTaskbar = false;

                var tb = new TextBox();
                tb.Multiline = true;
                tb.ReadOnly = true;
                tb.ScrollBars = ScrollBars.Both;
                tb.WordWrap = false;
                tb.Dock = DockStyle.Fill;
                tb.Font = new Font("Consolas", 9F);
                tb.BackColor = Color.White;
                tb.Text = text;
                tb.SelectionStart = 0;
                tb.SelectionLength = 0;

                var bar = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(10) };
                var btnCopy = new Button { Text = "复制全部", Width = 96, Height = 28, Dock = DockStyle.Right };
                var btnClose = new Button { Text = "关闭", Width = 80, Height = 28, Dock = DockStyle.Right };
                btnCopy.Click += delegate { try { Clipboard.SetText(tb.Text); f.Close(); } catch { } };
                btnClose.Click += delegate { f.Close(); };
                bar.Controls.Add(btnCopy);
                bar.Controls.Add(btnClose);

                f.Controls.Add(tb);
                f.Controls.Add(bar);
                f.ShowDialog(this);
            }
        }

        private void CopyRow()
        {
            var a = CurrentAlert();
            if (a == null) return;
            try { Clipboard.SetText(a.Raw); lblBar.Text = "已复制到剪贴板"; }
            catch { }
        }

        private void ExportCsv()
        {
            if (alerts.Count == 0)
            {
                MessageBox.Show("还没有告警可导出。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (var dlg = new SaveFileDialog())
            {
                dlg.Filter = "CSV 文件 (*.csv)|*.csv";
                dlg.FileName = "snort告警_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".csv";
                if (dlg.ShowDialog() != DialogResult.OK) return;
                var sb = new StringBuilder();
                sb.AppendLine("时间,级别,规则SID,告警消息,中文说明,协议,源地址,目标地址");
                foreach (var a in alerts)
                {
                    var level = a.Priority <= 1 ? "高" : (a.Priority == 2 ? "中" : "低");
                    sb.AppendLine(string.Join(",", new string[] {
                        Q(a.Time), Q(level), Q(a.Sid), Q(a.Msg), Q(a.Explain), Q(a.Proto), Q(a.Src), Q(a.Dst) }));
                }
                File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
                lblBar.Text = "已导出：" + dlg.FileName;
            }
        }

        private static string Q(string s)
        {
            if (s == null) return "\"\"";
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            SaveSettings();
            StopSnort();
            base.OnFormClosing(e);
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            if (args != null && args.Length > 0 && (args[0] == "--trace" || args[0] == "-t"))
            {
                RunTraceCli(args);
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try
            {
                Application.Run(new MainForm());
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.ToString(), "程序异常", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // 命令行取证导出：SnortChsPanel.exe --trace [输出文件]
        private static void RunTraceCli(string[] args)
        {
            var baseDir = AppDomain.CurrentDomain.BaseDirectory;
            var ini = Path.Combine(baseDir, "设置.ini");
            var logDir = "";
            try
            {
                if (File.Exists(ini))
                {
                    foreach (var line in File.ReadAllLines(ini, Encoding.UTF8))
                    {
                        int i = line.IndexOf('=');
                        if (i <= 0) continue;
                        if (line.Substring(0, i).Trim() == "日志目录") logDir = line.Substring(i + 1).Trim();
                    }
                }
            }
            catch { }
            if (logDir.Length == 0) logDir = Path.Combine(baseDir, "log");

            var outFile = args.Length > 1 && args[1].Trim().Length > 0
                ? args[1].Trim()
                : Path.Combine(baseDir, "溯源报告.txt");

            var sb = new StringBuilder();
            var alertFile = Path.Combine(logDir, "alert.ids");
            if (!File.Exists(alertFile))
            {
                sb.Append("未找到告警文件：").Append(alertFile);
            }
            else
            {
                Alert last = null;
                try
                {
                    foreach (var line in File.ReadAllLines(alertFile, Encoding.UTF8))
                    {
                        var a = MainForm.ParseLine(line);
                        if (a != null) last = a;
                    }
                }
                catch (Exception ex)
                {
                    sb.Append("读取告警文件失败：").Append(ex.Message);
                }
                if (last == null) sb.Append("告警文件里没有可解析的记录：").Append(alertFile);
                else sb.Append(MainForm.BuildTraceReport(last));
            }
            try
            {
                File.WriteAllText(outFile, sb.ToString(), new UTF8Encoding(true));
            }
            catch { }
        }
    }
}
