using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SnortChs
{
    // ==================== 一条检查结果 ====================
    public class CheckRow
    {
        public int Level;          // 0 通过 / 1 提醒 / 2 问题 / 3 信息
        public string Name;
        public string Detail;

        public CheckRow(int level, string name, string detail)
        {
            Level = level;
            Name = name;
            Detail = detail;
        }
    }

    // ==================== 环境工具 ====================
    public static class EnvUtil
    {
        public static bool IsAdmin()
        {
            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                    return new System.Security.Principal.WindowsPrincipal(id)
                        .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        public static bool HasChinese(string s)
        {
            return !string.IsNullOrEmpty(s) && Regex.IsMatch(s, @"[\u4e00-\u9fa5]");
        }

        /// <summary>读 PE 头判断位数：x64 / x86 / null</summary>
        public static string Machine(string file)
        {
            try
            {
                using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var br = new BinaryReader(fs))
                {
                    if (fs.Length < 0x100) return null;
                    fs.Position = 0x3C;
                    int pe = br.ReadInt32();
                    if (pe <= 0 || pe > fs.Length - 6) return null;
                    fs.Position = pe;
                    int sig = br.ReadInt32();
                    if (sig != 0x00004550) return null;
                    int machine = br.ReadUInt16();
                    if (machine == 0x8664) return "x64";
                    if (machine == 0x014c) return "x86";
                    return "0x" + machine.ToString("X4");
                }
            }
            catch { return null; }
        }

        /// <summary>运行 snort -V 取版本行</summary>
        public static string SnortVersion(string exe)
        {
            try
            {
                var psi = new ProcessStartInfo(exe, "-V");
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WorkingDirectory = Path.GetDirectoryName(exe);
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.StandardOutputEncoding = Encoding.UTF8;
                psi.StandardErrorEncoding = Encoding.UTF8;
                using (var p = Process.Start(psi))
                {
                    string se = p.StandardError.ReadToEnd();
                    string so = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(8000)) { try { p.Kill(); } catch { } }
                    foreach (var l in (se + "\n" + so).Split('\n'))
                        if (l.IndexOf("Version", StringComparison.OrdinalIgnoreCase) >= 0)
                            return l.Trim();
                }
            }
            catch { }
            return null;
        }

        /// <summary>跑一次 -T 校验，返回是否通过，tail 带回最后若干行输出</summary>
        public static bool SnortTest(string snortDir, string conf, out string tail)
        {
            tail = "";
            try
            {
                if (string.IsNullOrEmpty(conf) || !File.Exists(conf))
                {
                    tail = "配置文件不存在：" + conf;
                    return false;
                }
                var exe = Path.Combine(snortDir, "bin\\snort.exe");
                var psi = new ProcessStartInfo(exe, "-c \"" + conf + "\" -T -i 1");
                psi.WorkingDirectory = snortDir;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.StandardOutputEncoding = Encoding.UTF8;
                psi.StandardErrorEncoding = Encoding.UTF8;
                using (var p = Process.Start(psi))
                {
                    string se = p.StandardError.ReadToEnd();
                    string so = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(90000)) { try { p.Kill(); } catch { } tail = "校验超时"; return false; }
                    string all = (se + "\n" + so).Replace("\r", "");
                    var arr = all.Split('\n');
                    int take = Math.Min(14, arr.Length);
                    tail = string.Join("\r\n", arr.Skip(arr.Length - take).ToArray());
                    return all.IndexOf("successfully validated", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            catch (Exception ex) { tail = "运行失败：" + ex.Message; return false; }
        }

        /// <summary>在目标所在盘根创建无中文目录联接，返回联接路径</summary>
        public static string CreateJunction(string targetDir)
        {
            try
            {
                var root = Path.GetPathRoot(targetDir);
                if (string.IsNullOrEmpty(root)) return null;
                string[] names = { "Snort", "SnortLink", "SnortLink2", "SnortLink3" };
                foreach (var n in names)
                {
                    var cand = root.TrimEnd('\\') + "\\" + n;
                    if (Directory.Exists(cand))
                    {
                        if (File.Exists(Path.Combine(cand, "bin\\snort.exe")))
                        {
                            // 已有一个可用入口，直接复用
                            if (string.Equals(Path.GetFullPath(cand).TrimEnd('\\'), Path.GetFullPath(targetDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                                return null;   // 就是自己
                            return cand;
                        }
                        continue;
                    }
                    var psi = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + cand + "\" \"" + targetDir.TrimEnd('\\') + "\"");
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    using (var p = Process.Start(psi))
                    {
                        p.StandardOutput.ReadToEnd();
                        p.StandardError.ReadToEnd();
                        p.WaitForExit(15000);
                    }
                    if (File.Exists(Path.Combine(cand, "bin\\snort.exe"))) return cand;
                }
            }
            catch { }
            return null;
        }

        private static bool HasGateway(NetworkInterface n)
        {
            try
            {
                foreach (var g in n.GetIPProperties().GatewayAddresses)
                    if (g.Address != null && !g.Address.Equals(IPAddress.Any)) return true;
            }
            catch { }
            return false;
        }

        private static bool IsVirtualNic(NetworkInterface n)
        {
            string s = (n.Name + " " + n.Description).ToLowerInvariant();
            string[] keys = {
                "vmware", "virtualbox", "hyper-v", "vethernet", "tap-", "tap adapter",
                "vmnet", "loopback", "npcap", "wan miniport", "bluetooth", "zerotier", "tailscale", "openvpn"
            };
            foreach (var k in keys) if (s.IndexOf(k, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        /// <summary>按当前联网网卡推算 HOME_NET 网段（优先物理网卡，排除虚拟网卡）</summary>
        public static string DetectHomeNet()
        {
            string src;
            return DetectHomeNetEx(out src);
        }

        /// <summary>同上，并给出选中网卡名称（用于说明网段来自哪张卡）</summary>
        public static string DetectHomeNetEx(out string source)
        {
            source = null;
            try
            {
                var nics = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up
                             && n.NetworkInterfaceType != NetworkInterfaceType.Loopback
                             && n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                    .OrderByDescending(n => !IsVirtualNic(n))
                    .ThenByDescending(n => HasGateway(n))
                    .ToList();

                foreach (var n in nics)
                {
                    foreach (var ua in n.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (IPAddress.IsLoopback(ua.Address)) continue;
                        var b = ua.Address.GetAddressBytes();
                        if (b[0] == 169 && b[1] == 254) continue;      // 链路本地，跳过
                        int pl = ua.PrefixLength;
                        if (pl <= 0 || pl >= 32) pl = 24;
                        uint ip = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
                        uint mask = 0xFFFFFFFFu << (32 - pl);
                        uint net = ip & mask;
                        source = n.Name + (IsVirtualNic(n) ? "（虚拟网卡）" : "（物理网卡）");
                        return string.Format("{0}.{1}.{2}.{3}/{4}",
                            (net >> 24) & 0xFF, (net >> 16) & 0xFF, (net >> 8) & 0xFF, net & 0xFF, pl);
                    }
                }
            }
            catch { }
            return "any";
        }

        /// <summary>
        /// 抓包链路自检：判断虚拟机网络是 NAT 还是桥接、是否存在虚拟交换机抢网卡、
        /// Npcap 是否限制为仅管理员，直接影响"能不能看到攻击机的流量"。
        /// </summary>
        public static void NetLinkAdvice(out int level, out string detail)
        {
            level = 0;
            var notes = new List<string>();
            string advice = "";

            bool hasNat = false, hasHostOnly = false, hasVbox = false, hasVeth = false;

            try
            {
                foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string s = (n.Name + " " + n.Description).ToLowerInvariant();
                    if (s.IndexOf("vmnet8", StringComparison.Ordinal) >= 0) hasNat = true;
                    if (s.IndexOf("vmnet1", StringComparison.Ordinal) >= 0) hasHostOnly = true;
                    if (s.IndexOf("virtualbox", StringComparison.Ordinal) >= 0) hasVbox = true;
                    if (s.IndexOf("vethernet", StringComparison.Ordinal) >= 0) hasVeth = true;
                }
            }
            catch { }

            if (hasNat)
            {
                notes.Add("VMware NAT");
                advice = "Kali 若是 NAT 上网，它发往本机的流量已被改写成网关地址，物理网卡上看不到，只能在 VMnet8 上抓到出网部分。" +
                         "要完整抓到攻击机打本机的流量：把 Kali 改为「桥接」模式，或在面板里直接选 VMnet8 监听。";
                level = 1;
            }

            if (hasHostOnly)
            {
                notes.Add("VMware 仅主机");
                if (advice.Length == 0)
                    advice = "检测到仅主机网卡（VMnet1）：仅主机模式下 Kali 与主机之间的流量只走这张虚拟网卡，请确认面板里选的是 VMnet1。";
            }

            if (hasVbox)
            {
                notes.Add("VirtualBox");
                if (advice.Length == 0)
                    advice = "检测到 VirtualBox 虚拟网卡：要抓虚拟机流量，请在面板里选对应的 Host-Only 网卡，或把虚拟机网络改为「桥接」。";
            }
            if (hasVeth)
            {
                notes.Add("Hyper-V 虚拟交换机");
                advice = (advice.Length > 0 ? advice + " " : "") +
                         "检测到 vEthernet 虚拟交换机：物理网卡混杂模式可能被接管，抓包会看不到非本机流量。";
                if (level < 1) level = 1;
            }

            string np = NpcapInfo();
            if (np != null && np.IndexOf("仅管理员", StringComparison.Ordinal) >= 0)
            {
                notes.Add("Npcap 仅管理员");
                advice = (advice.Length > 0 ? advice + " " : "") + "Npcap 设置为仅管理员可用，普通权限启动抓不到任何包，请用管理员身份运行本程序。";
                level = 2;
            }

            if (notes.Count == 0)
                detail = "未检测到 NAT / 虚拟交换机限制，本机网卡可直接抓包";
            else
                detail = "已启用：" + string.Join("、", notes.ToArray()) + "。" + advice;

            if (detail.Length > 500) detail = detail.Substring(0, 497) + "…";
        }

        /// <summary>检测 Npcap / WinPcap</summary>
        public static string NpcapInfo()
        {
            string[] files = {
                @"C:\Windows\System32\Npcap\wpcap.dll",
                @"C:\Windows\System32\wpcap.dll",
                @"C:\Windows\SysWOW64\Npcap\wpcap.dll",
                @"C:\Windows\SysWOW64\wpcap.dll"
            };
            string hit = null;
            foreach (var f in files) { if (File.Exists(f)) { hit = f; break; } }

            string extra = "";
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Npcap"))
                {
                    if (k != null)
                    {
                        var w = k.GetValue("WinPcapCompatible");
                        if (w != null) extra += (Convert.ToInt32(w) == 1 ? " · 兼容模式已启用" : " · 兼容模式未启用");
                        var a = k.GetValue("AdminOnly");
                        if (a != null) extra += (Convert.ToInt32(a) == 0 ? " · 普通用户可抓包" : " · 仅管理员可抓包");
                    }
                }
            }
            catch { }

            if (hit == null && extra.Length == 0) return null;
            string name = "Npcap" + extra;
            if (hit != null) name += "（" + Path.GetDirectoryName(hit) + "）";
            return name;
        }
    }

    // ==================== 配置转换器 ====================
    public static class ConfFixer
    {
        /// <summary>
        /// 把官方 Linux 版 snort.conf 转成 Windows 可用版本。
        /// snortDir 用于判断 rules 文件是否存在；absDynDir 是动态预处理器绝对目录；
        /// homeNet 为空或 "any" 时不改写 HOME_NET。
        /// </summary>
        public static string Convert(string templateText, string snortDir, string absDynDir, string homeNet, out int changed)
        {
            changed = 0;
            var lines = templateText.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
            var sb = new StringBuilder();
            bool inFtp = false;

            // Snort 2.9 判断"绝对路径"只看是否以 '/' 开头，Windows 的 C:/... 会被误判成相对路径，
            // 从而再拼一次配置文件所在目录（C:\Snort\etc\C:/Snort/etc/unicode.map）。
            // 因此 unicode map、include、规则变量一律按官方 Windows 版的写法：相对 etc 目录。
            string root = (snortDir ?? "").TrimEnd('\\', '/').Replace('\\', '/');
            string ruleVar = "../rules";
            string soVar = "../so_rules";
            string preprocVar = "../preproc_rules";

            foreach (var raw in lines)
            {
                string line = raw;
                string trim = line.Trim();

                if (trim.Length == 0) { sb.Append(line).Append("\n"); continue; }

                // 1) ftp_telnet 段状态跟踪（2.9.20 已移除该预处理器）
                if (Regex.IsMatch(trim, @"^preprocessor\s+ftp_telnet")) inFtp = true;
                else if (!char.IsWhiteSpace(line[0])) inFtp = false;

                if (trim.StartsWith("#"))
                {
                    sb.Append(line).Append("\n");
                    continue;
                }

                if (inFtp)
                {
                    sb.Append("# [2.9.20已移除] ").Append(line).Append("\n");
                    changed++;
                    continue;
                }

                // 2) var 路径变量 → 绝对路径
                var mv = Regex.Match(line, @"^(\s*)var\s+(\w+)\s+(\S+)\s*$");
                if (mv.Success)
                {
                    string nm = mv.Groups[2].Value;
                    string nv = null;
                    if (nm == "RULE_PATH" || nm == "WHITE_LIST_PATH" || nm == "BLACK_LIST_PATH") nv = ruleVar;
                    else if (nm == "SO_RULE_PATH") nv = soVar;
                    else if (nm == "PREPROC_RULE_PATH") nv = preprocVar;

                    if (nv != null && mv.Groups[3].Value != nv)
                    {
                        sb.Append(mv.Groups[1].Value).Append("var ").Append(nm).Append(' ').Append(nv).Append("\n");
                        changed++;
                        continue;
                    }
                }

                // 3) HOME_NET 按当前网卡自动填
                var mh = Regex.Match(line, @"^(\s*)ipvar\s+HOME_NET\s+(\S+)\s*$");
                if (mh.Success && !string.IsNullOrEmpty(homeNet) && homeNet != "any" && mh.Groups[2].Value != homeNet)
                {
                    sb.Append(mh.Groups[1].Value).Append("ipvar HOME_NET ").Append(homeNet).Append("\n");
                    changed++;
                    continue;
                }

                // 4) include
                var mi = Regex.Match(line, @"^(\s*)include\s+(\S+)\s*$");
                if (mi.Success)
                {
                    string tgt = mi.Groups[2].Value;
                    string low = tgt.ToLowerInvariant();
                    string rep = null;
                    if (low == "classification.config") rep = "include classification.config";
                    else if (low == "reference.config") rep = "include reference.config";
                    else if (low == "threshold.conf") rep = "include threshold.conf";

                    if (rep != null)
                    {
                        sb.Append(rep).Append("\n");
                        changed++;
                        continue;
                    }

                    var mr = Regex.Match(tgt, @"^\$(RULE_PATH|SO_RULE_PATH|PREPROC_RULE_PATH)/([^/\\]+)$");
                    if (mr.Success)
                    {
                        string vn = mr.Groups[1].Value;
                        string fn = mr.Groups[2].Value;
                        string sub = vn == "RULE_PATH" ? "rules" : (vn == "SO_RULE_PATH" ? "so_rules" : "preproc_rules");
                        string full = Path.Combine(root, sub, fn);
                        if (File.Exists(full)) sb.Append(line).Append("\n");
                        else { sb.Append("# [缺文件已注释] ").Append(line).Append("\n"); changed++; }
                        continue;
                    }
                }

                // 5) dynamic 三行
                if (Regex.IsMatch(line, @"^\s*dynamicpreprocessor\s+directory"))
                {
                    sb.Append("dynamicpreprocessor directory ").Append(absDynDir).Append("\n");
                    changed++;
                    continue;
                }
                if (Regex.IsMatch(line, @"^\s*dynamicengine\s"))
                {
                    sb.Append("# [Windows 版不加载动态引擎] ").Append(line).Append("\n");
                    changed++;
                    continue;
                }
                if (Regex.IsMatch(line, @"^\s*dynamicdetection\s+directory"))
                {
                    sb.Append("# [Windows 无 snort_dynamicrules 目录] ").Append(line).Append("\n");
                    changed++;
                    continue;
                }

                // 6) unicode 映射表 → 相对 etc 目录（裸文件名），避免被二次拼接
                if (line.IndexOf("iis_unicode_map", StringComparison.OrdinalIgnoreCase) >= 0
                    && !Regex.IsMatch(line, @"iis_unicode_map\s+unicode\.map\b", RegexOptions.IgnoreCase))
                {
                    sb.Append(Regex.Replace(line, @"iis_unicode_map\s+\S+", "iis_unicode_map unicode.map")).Append("\n");
                    changed++;
                    continue;
                }

                // 7) 残留 Linux 绝对路径
                if (line.IndexOf("/usr/local/", StringComparison.Ordinal) >= 0
                    || line.IndexOf("/etc/snort", StringComparison.Ordinal) >= 0)
                {
                    sb.Append("# [Linux 路径已注释] ").Append(line).Append("\n");
                    changed++;
                    continue;
                }

                sb.Append(line).Append("\n");
            }

            return sb.ToString();
        }
    }

    // ==================== 自检窗口 ====================
    public class EnvCheckForm : Form
    {
        public string FixedSnortDir;
        public string FixedConfPath;

        private string snortDir;
        private string confPath;
        private DataGridView grid;
        private Label lblStatus;
        private Label lblPath;
        private Button btnFix, btnRecheck, btnCopy, btnClose;
        private bool fixing;
        private string lastReport = "";

        public EnvCheckForm(string dir, string conf)
        {
            snortDir = dir;
            confPath = conf;
            FixedSnortDir = dir;
            FixedConfPath = conf;

            Text = "环境自检与一键修复";
            Width = 1000;
            Height = 700;
            MinimumSize = new Size(880, 560);
            StartPosition = FormStartPosition.CenterParent;
            Font = new Font("微软雅黑", 9F);
            BackColor = Color.FromArgb(246, 247, 250);

            BuildUi();
            Recheck();
        }

        private void BuildUi()
        {
            var top = new Panel { Dock = DockStyle.Top, Height = 96, BackColor = Color.White, Padding = new Padding(16, 10, 16, 8) };
            var t1 = new Label
            {
                Text = "环境自检与一键修复",
                Font = new Font("微软雅黑", 12F, FontStyle.Bold),
                Location = new Point(16, 10),
                AutoSize = true,
                ForeColor = Color.FromArgb(40, 46, 56)
            };
            var t2 = new Label
            {
                Text = "检查 Snort 安装、路径、依赖、驱动与配置，可直接生成 Windows 可用配置。本工具仅供学习参考。",
                Location = new Point(16, 40),
                AutoSize = true,
                ForeColor = Color.FromArgb(110, 118, 128)
            };
            lblPath = new Label
            {
                Text = "",
                Location = new Point(16, 64),
                AutoSize = true,
                ForeColor = Color.FromArgb(130, 138, 148)
            };
            top.Controls.AddRange(new Control[] { t1, t2, lblPath });

            grid = new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = true,
                BackgroundColor = Color.White,
                BorderStyle = BorderStyle.None,
                GridColor = Color.FromArgb(232, 234, 238),
                AllowUserToResizeRows = false
            };
            grid.Columns.Add("st", "状态");
            grid.Columns.Add("nm", "检查项");
            grid.Columns.Add("dt", "结论与建议");
            grid.Columns["st"].FillWeight = 9;
            grid.Columns["nm"].FillWeight = 20;
            grid.Columns["dt"].FillWeight = 71;
            grid.ColumnHeadersDefaultCellStyle.Font = new Font("微软雅黑", 9F, FontStyle.Bold);
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(238, 240, 245);
            grid.RowTemplate.Height = 26;
            grid.DefaultCellStyle.WrapMode = DataGridViewTriState.False;
            grid.CellDoubleClick += delegate (object s, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0) return;
                try { Clipboard.SetText(Convert.ToString(grid.Rows[e.RowIndex].Cells["dt"].Value)); } catch { }
            };

            var bar = new Panel { Dock = DockStyle.Bottom, Height = 50, BackColor = Color.FromArgb(238, 240, 245), Padding = new Padding(12, 10, 12, 10) };

            btnClose = new Button { Text = "关闭", Dock = DockStyle.Right, Width = 82, Height = 28 };
            btnClose.Click += delegate { Close(); };

            btnRecheck = new Button { Text = "重新检测", Dock = DockStyle.Right, Width = 92, Height = 28 };
            btnRecheck.Click += delegate { Recheck(); };

            btnCopy = new Button { Text = "复制报告", Dock = DockStyle.Right, Width = 92, Height = 28 };
            btnCopy.Click += delegate
            {
                try { Clipboard.SetText(lastReport); lblStatus.Text = "报告已复制到剪贴板"; }
                catch (Exception ex) { MessageBox.Show("复制失败：" + ex.Message); }
            };

            btnFix = new Button
            {
                Text = "一键修复并生成配置",
                Dock = DockStyle.Right,
                Width = 168,
                Height = 28,
                BackColor = Color.FromArgb(33, 150, 83),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnFix.Click += delegate { DoFix(); };

            lblStatus = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Text = ""
            };

            bar.Controls.Add(lblStatus);
            bar.Controls.Add(btnFix);
            bar.Controls.Add(btnCopy);
            bar.Controls.Add(btnRecheck);
            bar.Controls.Add(btnClose);

            Controls.Add(grid);
            Controls.Add(bar);
            Controls.Add(top);
        }

        private void Recheck()
        {
            grid.Rows.Clear();
            var rows = Inspect();
            foreach (var r in rows) AddRow(r);

            int fails = rows.Count(x => x.Level == 2);
            int warns = rows.Count(x => x.Level == 1);
            if (fails > 0)
            {
                lblStatus.Text = "发现 " + fails + " 项必须处理的问题，可点右侧【一键修复并生成配置】";
                lblStatus.ForeColor = Color.FromArgb(200, 40, 40);
            }
            else if (warns > 0)
            {
                lblStatus.Text = "有 " + warns + " 项提醒，一般不影响使用";
                lblStatus.ForeColor = Color.FromArgb(196, 120, 0);
            }
            else
            {
                lblStatus.Text = "环境检查全部通过，可直接开始监听";
                lblStatus.ForeColor = Color.FromArgb(33, 150, 83);
            }

            lblPath.Text = "Snort 目录：" + (string.IsNullOrEmpty(snortDir) ? "（未设置）" : snortDir)
                         + "    配置文件：" + (string.IsNullOrEmpty(confPath) ? "（未设置）" : confPath);

            var rb = new StringBuilder();
            rb.AppendLine("Snort 中文面板 · 环境自检报告");
            rb.AppendLine("时间：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            rb.AppendLine("目录：" + snortDir);
            rb.AppendLine("配置：" + confPath);
            rb.AppendLine(new string('-', 60));
            foreach (var r in rows)
            {
                string mark = r.Level == 0 ? "[通过]" : (r.Level == 1 ? "[提醒]" : (r.Level == 2 ? "[问题]" : "[信息]"));
                rb.AppendLine(mark + " " + r.Name + "：" + r.Detail);
            }
            lastReport = rb.ToString();
        }

        private void AddRow(CheckRow r)
        {
            string mark = r.Level == 0 ? "✓ 通过" : (r.Level == 1 ? "▲ 提醒" : (r.Level == 2 ? "✗ 问题" : "· 信息"));
            int idx = grid.Rows.Add(mark, r.Name, r.Detail);
            Color c = r.Level == 0 ? Color.FromArgb(33, 120, 70)
                    : r.Level == 1 ? Color.FromArgb(196, 120, 0)
                    : r.Level == 2 ? Color.FromArgb(200, 40, 40)
                    : Color.FromArgb(110, 118, 128);
            grid.Rows[idx].DefaultCellStyle.ForeColor = c;
            grid.Rows[idx].Cells["st"].Style.Font = new Font("微软雅黑", 9F, FontStyle.Bold);
        }

        // ---------- 检测 ----------
        private List<CheckRow> Inspect()
        {
            var rows = new List<CheckRow>();

            rows.Add(new CheckRow(3, "操作系统",
                Environment.OSVersion.VersionString + "，" + (Environment.Is64BitOperatingSystem ? "64 位系统" : "32 位系统")
                + "，.NET " + Environment.Version));
            rows.Add(new CheckRow(3, "当前权限",
                EnvUtil.IsAdmin()
                    ? "管理员权限（可创建无中文目录联接、可抓全部网卡）"
                    : "普通用户（Npcap 允许普通用户抓包；若安装路径含中文，自动创建联接需以管理员运行）"));

            string exe = string.IsNullOrEmpty(snortDir) ? null : Path.Combine(snortDir, "bin\\snort.exe");
            if (exe == null || !File.Exists(exe))
            {
                rows.Add(new CheckRow(2, "Snort 主程序",
                    "未找到 " + (string.IsNullOrEmpty(exe) ? "（请先在主界面选择 Snort 目录）" : exe)));
                return rows;
            }
            rows.Add(new CheckRow(0, "Snort 主程序", exe));

            string ver = EnvUtil.SnortVersion(exe);
            rows.Add(ver != null
                ? new CheckRow(0, "Snort 版本", ver)
                : new CheckRow(1, "Snort 版本", "无法读取版本信息（snort -V 无输出），不影响运行"));

            string mach = EnvUtil.Machine(exe);
            rows.Add(new CheckRow(3, "程序位数", mach != null ? mach : "无法识别"));

            // 安装路径字符
            if (EnvUtil.HasChinese(snortDir))
                rows.Add(new CheckRow(2, "安装路径",
                    "路径含中文：" + snortDir + "。Snort 2.9 处理路径用 ANSI 编码，会报 Illegal byte sequence。"
                    + "可点【一键修复】自动在该盘根创建无中文入口（需管理员）"));
            else if (snortDir.IndexOf(' ') >= 0)
                rows.Add(new CheckRow(1, "安装路径", "路径含空格，建议改到无空格目录更稳"));
            else
                rows.Add(new CheckRow(0, "安装路径", "不含中文与空格"));

            // 动态库位数
            string dynDir = Path.Combine(snortDir, "lib\\snort_dynamicpreprocessor");
            if (Directory.Exists(dynDir))
            {
                var dlls = Directory.GetFiles(dynDir, "*.dll");
                var bad = new List<string>();
                foreach (var d in dlls)
                {
                    string m = EnvUtil.Machine(d);
                    if (m != null && mach != null && m != mach) bad.Add(Path.GetFileName(d) + "（" + m + "）");
                }
                if (bad.Count == 0)
                    rows.Add(new CheckRow(0, "动态库位数", dlls.Length + " 个 DLL，与主程序一致（" + mach + "）"));
                else
                    rows.Add(new CheckRow(2, "动态库位数", "与主程序不一致，会加载失败：" + string.Join("、", bad.ToArray())));
            }
            else
            {
                rows.Add(new CheckRow(1, "动态库目录", "缺少 lib\\snort_dynamicpreprocessor，动态预处理器不可用"));
            }

            // etc 依赖文件
            string[] needEtc = { "classification.config", "reference.config", "threshold.conf", "unicode.map", "gen-msg.map" };
            var missEtc = needEtc.Where(f => !File.Exists(Path.Combine(snortDir, "etc", f))).ToList();
            rows.Add(missEtc.Count == 0
                ? new CheckRow(0, "配置依赖文件", "etc 下必需文件齐全")
                : new CheckRow(2, "配置依赖文件", "缺少：" + string.Join("、", missEtc.ToArray())));

            // 规则文件
            string[] needRules = { "local.rules", "white_list.rules", "black_list.rules" };
            var missRules = needRules.Where(f => !File.Exists(Path.Combine(snortDir, "rules", f))).ToList();
            rows.Add(missRules.Count == 0
                ? new CheckRow(0, "规则文件", "rules 下基础文件齐全")
                : new CheckRow(1, "规则文件", "缺少：" + string.Join("、", missRules.ToArray()) + "（一键修复会创建空文件）"));

            // 配置文件
            if (string.IsNullOrEmpty(confPath) || !File.Exists(confPath))
            {
                rows.Add(new CheckRow(2, "配置文件", "未指定或不存在：" + confPath));
            }
            else
            {
                rows.Add(new CheckRow(0, "配置文件", confPath));
                string text = "";
                try { text = File.ReadAllText(confPath, Encoding.UTF8); }
                catch { try { text = File.ReadAllText(confPath); } catch { } }

                // 只检查"生效行"：被 # 注释掉的 Linux 路径是转换时有意保留的，不算问题
                bool linuxPath = false;
                foreach (var raw in text.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n'))
                {
                    string tl = raw.Trim();
                    if (tl.Length == 0 || tl.StartsWith("#")) continue;
                    if (tl.IndexOf("/usr/local/", StringComparison.Ordinal) >= 0
                        || tl.IndexOf("/etc/snort", StringComparison.Ordinal) >= 0)
                    {
                        linuxPath = true;
                        break;
                    }
                }
                rows.Add(linuxPath
                    ? new CheckRow(2, "配置内容", "生效行里仍有 Linux 绝对路径（/usr/local 或 /etc/snort），Windows 无法加载。点『一键修复』会重新生成 snort-win.conf")
                    : new CheckRow(0, "配置内容", "生效行中未发现 Linux 绝对路径（被注释的残留不算）"));

                bool ftp = Regex.IsMatch(text, @"(?m)^preprocessor\s+ftp_telnet");
                rows.Add(ftp
                    ? new CheckRow(2, "已移除预处理器", "配置中仍有 preprocessor ftp_telnet（2.9.20 已移除，会报 Unknown preprocessor）")
                    : new CheckRow(0, "已移除预处理器", "无 ftp_telnet 残留"));

                var mDyn = Regex.Match(text, @"(?m)^dynamicpreprocessor\s+directory\s+(\S+)");
                if (mDyn.Success)
                {
                    string d = mDyn.Groups[1].Value;
                    bool linux = d.StartsWith("/");
                    bool cn = EnvUtil.HasChinese(d);
                    if (linux) rows.Add(new CheckRow(2, "动态库路径", d + "（Linux 路径，Windows 无法定位）"));
                    else if (cn) rows.Add(new CheckRow(2, "动态库路径", d + "（含中文，会加载失败）"));
                    else rows.Add(new CheckRow(0, "动态库路径", d));
                }
            }

            // Npcap
            string npcap = EnvUtil.NpcapInfo();
            if (npcap == null)
                rows.Add(new CheckRow(2, "抓包驱动", "未检测到 Npcap，请先安装 https://npcap.com/ 并勾选 WinPcap 兼容模式"));
            else if (npcap.IndexOf("兼容模式未启用", StringComparison.Ordinal) >= 0)
                rows.Add(new CheckRow(1, "抓包驱动", npcap + "。Snort 2.9 使用 WinPcap 接口，需要启用兼容模式"));
            else
                rows.Add(new CheckRow(0, "抓包驱动", npcap));

            // 网卡
            try
            {
                var nics = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up).ToList();
                string src;
                string home = EnvUtil.DetectHomeNetEx(out src);
                bool virtualOnly = src != null && src.IndexOf("虚拟网卡", StringComparison.Ordinal) >= 0;
                rows.Add(new CheckRow(virtualOnly ? 1 : 0, "可用网卡",
                    nics.Count + " 个已启用接口；HOME_NET 取自 " + (src != null ? src : "未识别") + " → " + home
                    + (virtualOnly ? "。当前没有物理网卡在线，若已接网线/连 WiFi 请重开本窗口再检测" : "")));
            }
            catch { }

            // 抓包链路（能不能看到虚拟机的流量）
            try
            {
                int lv;
                string detail;
                EnvUtil.NetLinkAdvice(out lv, out detail);
                rows.Add(new CheckRow(lv, "抓包链路", detail));
            }
            catch { }

            return rows;
        }

        // ---------- 修复 ----------
        private void DoFix()
        {
            if (fixing) return;
            fixing = true;
            btnFix.Enabled = false;
            btnRecheck.Enabled = false;
            lblStatus.ForeColor = Color.FromArgb(60, 66, 76);
            lblStatus.Text = "正在修复并校验，请稍候（约 10~30 秒）…";

            var log = new StringBuilder();
            var t = new Thread(delegate ()
            {
                string newDir = snortDir;
                string newConf = confPath;
                try
                {
                    // 1. 中文路径 → 建无中文入口
                    if (EnvUtil.HasChinese(snortDir))
                    {
                        string link = EnvUtil.CreateJunction(snortDir);
                        if (link != null)
                        {
                            newDir = link;
                            log.AppendLine("【成功】已创建无中文入口：" + link + " → " + snortDir);
                        }
                        else
                        {
                            log.AppendLine("【失败】创建无中文入口失败。请右键本程序『以管理员身份运行』后重试。");
                        }
                    }
                    else
                    {
                        log.AppendLine("【跳过】安装路径不含中文，无需创建联接。");
                    }

                    // 2. 补齐基础规则文件
                    string rulesDir = Path.Combine(newDir, "rules");
                    Directory.CreateDirectory(rulesDir);
                    string[] needRules = { "local.rules", "white_list.rules", "black_list.rules" };
                    foreach (var f in needRules)
                    {
                        string p = Path.Combine(rulesDir, f);
                        if (!File.Exists(p))
                        {
                            File.WriteAllText(p, "", new UTF8Encoding(false));
                            log.AppendLine("【成功】创建空规则文件 rules\\" + f);
                        }
                    }

                    // 3. 生成 Windows 可用配置
                    string etcDir = Path.Combine(newDir, "etc");
                    string tpl = Path.Combine(etcDir, "snort.conf");
                    if (File.Exists(tpl))
                    {
                        string homeNet = EnvUtil.DetectHomeNet();
                        string absDyn = Path.Combine(newDir, "lib\\snort_dynamicpreprocessor").Replace('\\', '/') + "/";
                        string text = File.ReadAllText(tpl, Encoding.UTF8);
                        int changed;
                        string outText = ConfFixer.Convert(text, newDir, absDyn, homeNet, out changed);
                        newConf = Path.Combine(etcDir, "snort-win.conf");
                        File.WriteAllText(newConf, outText, new UTF8Encoding(false));
                        log.AppendLine("【成功】生成配置：" + newConf);
                        log.AppendLine("        改动 " + changed + " 处；HOME_NET=" + homeNet + "；动态库目录=" + absDyn);
                    }
                    else
                    {
                        log.AppendLine("【失败】未找到官方模板 etc\\snort.conf，无法生成配置。");
                    }

                    // 4. 校验
                    log.AppendLine("【校验】正在运行 snort -T …");
                    string tail;
                    bool ok = EnvUtil.SnortTest(newDir, newConf, out tail);
                    log.AppendLine(ok
                        ? "【校验通过】Snort successfully validated the configuration"
                        : "【校验未通过】请查看下方输出定位原因");
                    log.AppendLine("---------- snort -T 输出（末尾）----------");
                    log.AppendLine(tail);
                }
                catch (Exception ex)
                {
                    log.AppendLine("【异常】" + ex.Message);
                }

                string nd = newDir;
                string nc = newConf;
                string text2 = log.ToString();
                try
                {
                    BeginInvoke(new Action(delegate { AfterFix(nd, nc, text2); }));
                }
                catch { }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void AfterFix(string nd, string nc, string logText)
        {
            fixing = false;
            btnFix.Enabled = true;
            btnRecheck.Enabled = true;
            FixedSnortDir = nd;
            FixedConfPath = nc;
            snortDir = nd;
            confPath = nc;
            Recheck();
            ShowLog(logText);
        }

        private void ShowLog(string text)
        {
            var f = new Form();
            f.Text = "修复详情";
            f.Width = 820;
            f.Height = 500;
            f.StartPosition = FormStartPosition.CenterParent;
            f.Font = new Font("微软雅黑", 9F);
            f.MinimizeBox = false;

            var tb = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                WordWrap = false,
                Font = new Font("Consolas", 9F),
                Text = text
            };
            var bp = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(10, 8, 10, 8) };
            var b1 = new Button { Text = "关闭", Dock = DockStyle.Right, Width = 88 };
            b1.Click += delegate { f.Close(); };
            var b2 = new Button { Text = "复制全部", Dock = DockStyle.Right, Width = 100 };
            b2.Click += delegate { try { Clipboard.SetText(tb.Text); } catch { } };
            bp.Controls.Add(b1);
            bp.Controls.Add(b2);

            f.Controls.Add(tb);
            f.Controls.Add(bp);
            f.ShowDialog(this);
        }
    }

    /// <summary>
    /// 配置与本机环境一致性检查：换机器 / 换目录 / 换网段后，配置里写死的
    /// 动态库绝对路径、HOME_NET 网段、unicode 映射写法会失效，这里负责发现并就地修正。
    /// </summary>
    public static class ConfRepair
    {
        public class Issue
        {
            public string Kind;
            public string Current;
            public string Expected;
            public override string ToString()
            {
                return Kind + "：" + Current + " → " + Expected;
            }
        }

        private static readonly Regex DynRe = new Regex(@"^\s*dynamicpreprocessor\s+directory\s+(.+?)\s*$", RegexOptions.IgnoreCase);
        private static readonly Regex HomeRe = new Regex(@"^(\s*ipvar\s+HOME_NET\s+)(\S+)\s*$", RegexOptions.IgnoreCase);
        private static readonly Regex UniRe = new Regex(@"iis_unicode_map\s+(\S+)", RegexOptions.IgnoreCase);

        public static string ExpectDynDir(string snortDir)
        {
            return (snortDir ?? "").TrimEnd('\\', '/').Replace('\\', '/') + "/lib/snort_dynamicpreprocessor/";
        }

        /// <summary>比较配置与本机环境的差异，返回问题列表（空表示一致）</summary>
        public static List<Issue> Check(string confPath, string snortDir)
        {
            var list = new List<Issue>();
            if (string.IsNullOrEmpty(confPath) || !File.Exists(confPath)) return list;

            string expectDyn = ExpectDynDir(snortDir);
            string expectHome = EnvUtil.DetectHomeNet();
            bool dynSeen = false, homeSeen = false, uniSeen = false;

            string[] lines;
            try { lines = File.ReadAllLines(confPath, Encoding.UTF8); }
            catch { return list; }

            foreach (var raw in lines)
            {
                string t = raw.Trim();
                if (t.Length == 0 || t.StartsWith("#")) continue;

                var md = DynRe.Match(t);
                if (md.Success && !dynSeen)
                {
                    dynSeen = true;
                    string cur = md.Groups[1].Value.Replace('\\', '/').TrimEnd('/');
                    if (!string.Equals(cur, expectDyn.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
                        list.Add(new Issue { Kind = "动态库目录", Current = md.Groups[1].Value, Expected = expectDyn });
                    continue;
                }

                var mh = HomeRe.Match(t);
                if (mh.Success && !homeSeen)
                {
                    homeSeen = true;
                    string cur = mh.Groups[2].Value;
                    // 多网段写法 [a,b] 或 any 是用户主动设的，不判为不一致
                    bool multi = cur.StartsWith("[") || cur.IndexOf(',') >= 0;
                    if (expectHome != "any" && !multi && !string.Equals(cur, expectHome, StringComparison.OrdinalIgnoreCase))
                        list.Add(new Issue { Kind = "HOME_NET 网段", Current = cur, Expected = expectHome });
                    continue;
                }

                var mu = UniRe.Match(t);
                if (mu.Success && !uniSeen)
                {
                    uniSeen = true;
                    string cur = mu.Groups[1].Value;
                    if (!string.Equals(cur, "unicode.map", StringComparison.OrdinalIgnoreCase))
                        list.Add(new Issue { Kind = "unicode 映射表", Current = cur, Expected = "unicode.map" });
                }
            }

            return list;
        }

        /// <summary>就地修正（只改这三类行，其余内容与自定义规则原样保留）</summary>
        public static int Fix(string confPath, string snortDir, out string report)
        {
            report = "";
            if (string.IsNullOrEmpty(confPath) || !File.Exists(confPath)) return 0;

            string expectDyn = ExpectDynDir(snortDir);
            string expectHome = EnvUtil.DetectHomeNet();
            var sb = new StringBuilder();
            int changed = 0;

            string[] lines;
            try { lines = File.ReadAllLines(confPath, Encoding.UTF8); }
            catch { return 0; }

            foreach (var raw in lines)
            {
                string t = raw.Trim();
                if (t.Length > 0 && !t.StartsWith("#"))
                {
                    var md = DynRe.Match(t);
                    if (md.Success)
                    {
                        string cur = md.Groups[1].Value.Replace('\\', '/').TrimEnd('/');
                        if (!string.Equals(cur, expectDyn.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
                        {
                            sb.Append("dynamicpreprocessor directory ").Append(expectDyn).Append("\n");
                            changed++;
                            continue;
                        }
                    }

                    var mh = HomeRe.Match(t);
                    if (mh.Success && expectHome != "any")
                    {
                        string cur = mh.Groups[2].Value;
                        bool multi = cur.StartsWith("[") || cur.IndexOf(',') >= 0;
                        if (!multi && !string.Equals(cur, expectHome, StringComparison.OrdinalIgnoreCase))
                        {
                            sb.Append(mh.Groups[1].Value).Append(expectHome).Append("\n");
                            changed++;
                            continue;
                        }
                    }

                    var mu = UniRe.Match(t);
                    if (mu.Success && !string.Equals(mu.Groups[1].Value, "unicode.map", StringComparison.OrdinalIgnoreCase))
                    {
                        sb.Append(UniRe.Replace(t, "iis_unicode_map unicode.map")).Append("\n");
                        changed++;
                        continue;
                    }
                }

                sb.Append(raw.Replace("\r", "").Replace("\n", "")).Append("\n");
            }

            if (changed > 0)
            {
                try { File.WriteAllText(confPath, sb.ToString(), new UTF8Encoding(false)); }
                catch (Exception ex) { report = "写入失败：" + ex.Message; return 0; }
            }

            report = changed == 0 ? "配置与本机环境一致，无需修改" : ("已修正 " + changed + " 处");
            return changed;
        }
    }
}
