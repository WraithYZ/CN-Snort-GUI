using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace SnortChs
{
    /// <summary>内置原版 Snort 的一键部署窗体（安装器与面板合并后的部署入口）</summary>
    public class DeployForm : Form
    {
        private TextBox txtDir;
        private Button btnBrowse, btnCheck, btnInstall, btnClose;
        private CheckBox chkConf, chkLink, chkNpcap;
        private DataGridView grid;
        private ProgressBar bar;
        private Label lblStatus;
        private bool busy;

        /// <summary>部署完成后回填：Snort 目录（无中文入口优先）</summary>
        public string FixedDir;
        /// <summary>部署完成后回填：配置文件路径</summary>
        public string FixedConf;

        public DeployForm(string initDir)
        {
            Text = "一键部署 Snort 2.9.20";
            Width = 760;
            Height = 620;
            MinimumSize = new Size(700, 560);
            StartPosition = FormStartPosition.CenterParent;
            Font = new Font("微软雅黑", 9F);
            BackColor = Color.FromArgb(246, 247, 250);
            MinimizeBox = false;
            BuildUi();
            if (!string.IsNullOrEmpty(initDir)) txtDir.Text = initDir;
            DoCheck();
        }

        // ---------- 内嵌资源 ----------
        private static Stream Res(string name)
        {
            try { return Assembly.GetExecutingAssembly().GetManifestResourceStream(name); }
            catch { return null; }
        }

        private static bool HasRes(string name)
        {
            using (var s = Res(name)) { return s != null; }
        }

        private static string ExtractTo(string res, string dst)
        {
            using (var s = Res(res))
            {
                if (s == null) return null;
                using (var fs = File.Create(dst)) s.CopyTo(fs);
            }
            return dst;
        }

        private void BuildUi()
        {
            var title = new Panel { Dock = DockStyle.Top, Height = 78, BackColor = Color.White, Padding = new Padding(18, 12, 18, 8) };
            var t1 = new Label
            {
                Text = "一键部署 Snort 2.9.20",
                Font = new Font("微软雅黑", 13F, FontStyle.Bold),
                Location = new Point(18, 12),
                AutoSize = true,
                ForeColor = Color.FromArgb(38, 44, 54)
            };
            var t2 = new Label
            {
                Text = "本程序已内置原版 Snort 2.9.20-WIN64 完整文件；安装时自动检测本机环境并改写为 Windows 可用配置。本工具仅供学习参考。",
                Location = new Point(18, 44),
                AutoSize = true,
                ForeColor = Color.FromArgb(110, 118, 128)
            };
            title.Controls.AddRange(new Control[] { t1, t2 });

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
                GridColor = Color.FromArgb(232, 234, 238),
                AllowUserToResizeRows = false
            };
            grid.Columns.Add("a", "检测项");
            grid.Columns.Add("b", "结果");
            grid.Columns["a"].FillWeight = 26;
            grid.Columns["b"].FillWeight = 74;
            grid.ColumnHeadersDefaultCellStyle.Font = new Font("微软雅黑", 9F, FontStyle.Bold);
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(238, 240, 245);
            grid.RowTemplate.Height = 25;

            var opt = new Panel { Dock = DockStyle.Top, Height = 116, BackColor = Color.White, Padding = new Padding(18, 10, 18, 8) };
            var l1 = new Label { Text = "安装目录", Location = new Point(18, 18), AutoSize = true };
            txtDir = new TextBox { Location = new Point(96, 15), Width = 480, Text = @"C:\Snort" };
            btnBrowse = new Button { Text = "浏览…", Location = new Point(584, 14), Width = 72, Height = 26 };
            btnBrowse.Click += delegate
            {
                using (var fbd = new FolderBrowserDialog())
                {
                    fbd.Description = "选择 Snort 安装目录";
                    if (Directory.Exists(txtDir.Text)) fbd.SelectedPath = txtDir.Text;
                    if (fbd.ShowDialog(this) == DialogResult.OK) txtDir.Text = fbd.SelectedPath;
                }
            };

            chkConf = new CheckBox
            {
                Text = "自动生成 Windows 可用的 snort-win.conf（改写 Linux 路径、注释已移除的预处理器、按本机网卡填 HOME_NET）",
                Location = new Point(18, 50),
                AutoSize = true,
                Checked = true
            };
            chkLink = new CheckBox
            {
                Text = "安装路径含中文时自动创建无中文目录联接",
                Location = new Point(18, 72),
                AutoSize = true,
                Checked = true
            };
            chkNpcap = new CheckBox
            {
                Text = "同时安装内置的 Npcap 抓包驱动（已安装则跳过）",
                Location = new Point(400, 72),
                AutoSize = true,
                Checked = false
            };
            opt.Controls.AddRange(new Control[] { l1, txtDir, btnBrowse, chkConf, chkLink, chkNpcap });

            var barPanel = new Panel { Dock = DockStyle.Bottom, Height = 54, BackColor = Color.FromArgb(238, 240, 245), Padding = new Padding(18, 8, 18, 8) };
            bar = new ProgressBar { Dock = DockStyle.Top, Height = 14, Minimum = 0, Maximum = 100 };
            lblStatus = new Label { Dock = DockStyle.Bottom, Height = 22, Text = "就绪", TextAlign = ContentAlignment.MiddleLeft };
            barPanel.Controls.Add(lblStatus);
            barPanel.Controls.Add(bar);

            var btnPanel = new Panel { Dock = DockStyle.Bottom, Height = 54, BackColor = Color.White, Padding = new Padding(18, 12, 18, 12) };
            btnClose = new Button { Text = "关闭", Dock = DockStyle.Right, Width = 84, Height = 30 };
            btnClose.Click += delegate { if (!busy) Close(); };
            btnInstall = new Button
            {
                Text = "开始安装",
                Dock = DockStyle.Right,
                Width = 120,
                Height = 30,
                BackColor = Color.FromArgb(33, 150, 83),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnInstall.Click += delegate { DoInstall(); };
            btnCheck = new Button { Text = "重新检测", Dock = DockStyle.Right, Width = 96, Height = 30 };
            btnCheck.Click += delegate { DoCheck(); };
            btnPanel.Controls.Add(btnClose);
            btnPanel.Controls.Add(btnInstall);
            btnPanel.Controls.Add(btnCheck);

            Controls.Add(grid);
            Controls.Add(barPanel);
            Controls.Add(btnPanel);
            Controls.Add(opt);
            Controls.Add(title);
        }

        // ---------- 检测 ----------
        private void DoCheck()
        {
            string dir = txtDir.Text.Trim();
            grid.Rows.Clear();

            Add("操作系统", Environment.OSVersion.VersionString + "，" + (Environment.Is64BitOperatingSystem ? "64 位" : "32 位"));
            Add("当前权限", EnvUtil.IsAdmin() ? "管理员" : "普通用户");

            string dv = DepScannerDotNet();
            Add(".NET Framework", dv != null ? dv : "未检测到");

            string npcap = EnvUtil.NpcapInfo();
            Add("Npcap 抓包驱动", npcap != null ? npcap : "未安装");

            Add("内置安装包", HasRes("snort.zip") ? "原版 Snort 2.9.20-WIN64 完整文件（3.9 MB）" : "缺失");

            if (string.IsNullOrEmpty(dir))
            {
                Add("目标目录", "未填写");
            }
            else
            {
                bool cn = EnvUtil.HasChinese(dir);
                bool rooted = Path.IsPathRooted(dir);
                string note = "";
                if (!rooted) note = "（不是完整路径）";
                if (cn) note += "（含中文）";
                Add("目标目录", dir + note);
            }

            string existing = null;
            string[] guess = { dir, @"C:\Snort", @"D:\Snort",
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Snort") };
            foreach (var g in guess)
            {
                if (string.IsNullOrEmpty(g)) continue;
                if (File.Exists(Path.Combine(g, "bin\\snort.exe"))) { existing = g; break; }
            }

            if (existing != null)
            {
                string ver = EnvUtil.SnortVersion(Path.Combine(existing, "bin\\snort.exe"));
                Add("已安装的 Snort", existing + (ver != null ? "  |  " + ver : ""));
            }
            else
            {
                Add("已安装的 Snort", "未检测到");
            }
        }

        private string DepScannerDotNet()
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
                {
                    if (k == null) return null;
                    var rel = k.GetValue("Release");
                    if (rel == null) return null;
                    int r = Convert.ToInt32(rel);
                    if (r >= 533320) return "4.8.1";
                    if (r >= 528040) return "4.8";
                    if (r >= 461808) return "4.7.2";
                    if (r >= 460798) return "4.7";
                    if (r >= 394802) return "4.6.2";
                    return "4.x";
                }
            }
            catch { return null; }
        }

        private void Add(string k, string v)
        {
            grid.Rows.Add(k, v);
        }

        private void Report(string text, int pct)
        {
            try
            {
                BeginInvoke((Action)delegate
                {
                    if (pct >= 0) bar.Value = Math.Min(100, Math.Max(0, pct));
                    lblStatus.Text = text;
                });
            }
            catch { }
        }

        // ---------- 安装 ----------
        private void DoInstall()
        {
            if (busy) return;
            string target = txtDir.Text.Trim();

            if (string.IsNullOrEmpty(target) || !Path.IsPathRooted(target))
            {
                MessageBox.Show("安装目录必须是完整的绝对路径。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!HasRes("snort.zip"))
            {
                MessageBox.Show("安装包内缺少 Snort 文件。", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            if (File.Exists(Path.Combine(target, "bin\\snort.exe")))
            {
                var r = MessageBox.Show(
                    "目标目录已存在 Snort：\n" + target + "\n\n继续安装会覆盖同名的程序文件与配置模板（你自建的 test.conf 等不会被删除）。是否继续？",
                    "确认覆盖", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (r != DialogResult.Yes) return;
            }

            bool wantConf = chkConf.Checked;
            bool wantLink = chkLink.Checked;
            bool wantNpcap = chkNpcap.Checked;

            busy = true;
            btnInstall.Enabled = false;
            btnCheck.Enabled = false;
            bar.Value = 0;
            var log = new StringBuilder();

            var t = new Thread(delegate ()
            {
                string tempZip = null;
                string tempDir = null;
                string finalDir = target;
                string confOut = null;
                bool ok = false;
                string error = null;

                try
                {
                    Report("正在解压安装包…", 8);
                    tempZip = Path.Combine(Path.GetTempPath(), "snort_bundle_" + DateTime.Now.Ticks + ".zip");
                    ExtractTo("snort.zip", tempZip);
                    tempDir = Path.Combine(Path.GetTempPath(), "snort_inst_" + DateTime.Now.Ticks);
                    Directory.CreateDirectory(tempDir);
                    ZipFile.ExtractToDirectory(tempZip, tempDir);

                    string root = FindRoot(tempDir);
                    if (root == null) throw new Exception("安装包内没有找到 bin\\snort.exe。");

                    Report("正在写入文件到 " + target + " …", 32);
                    Directory.CreateDirectory(target);
                    CopyAll(root, target);
                    log.AppendLine("【完成】文件已安装到 " + target);

                    string rulesDir = Path.Combine(target, "rules");
                    Directory.CreateDirectory(rulesDir);
                    foreach (var f in new string[] { "local.rules", "white_list.rules", "black_list.rules" })
                    {
                        string p = Path.Combine(rulesDir, f);
                        if (!File.Exists(p)) File.WriteAllText(p, "", new UTF8Encoding(false));
                    }
                    log.AppendLine("【完成】已准备基础规则文件");

                    if (wantLink && EnvUtil.HasChinese(target))
                    {
                        Report("正在创建无中文目录联接…", 45);
                        string link = EnvUtil.CreateJunction(target);
                        if (link != null)
                        {
                            finalDir = link;
                            log.AppendLine("【完成】无中文入口：" + link + " → " + target);
                        }
                        else
                        {
                            log.AppendLine("【警告】创建无中文联接失败（需要管理员权限），后续校验可能失败。");
                        }
                    }
                    else if (EnvUtil.HasChinese(target))
                    {
                        log.AppendLine("【警告】安装路径含中文且未创建联接，Snort 可能无法运行。");
                    }

                    string confPath = null;
                    if (wantConf)
                    {
                        Report("正在生成 Windows 配置…", 58);
                        string tpl = Path.Combine(finalDir, "etc\\snort.conf");
                        if (!File.Exists(tpl)) throw new Exception("安装后缺少 etc\\snort.conf。");

                        string homeNet = EnvUtil.DetectHomeNet();
                        string absDyn = Path.Combine(finalDir, "lib\\snort_dynamicpreprocessor").Replace('\\', '/') + "/";
                        int changed;
                        string txt = ConfFixer.Convert(File.ReadAllText(tpl, Encoding.UTF8), finalDir, absDyn, homeNet, out changed);

                        confPath = Path.Combine(finalDir, "etc\\snort-win.conf");
                        File.WriteAllText(confPath, txt, new UTF8Encoding(false));
                        log.AppendLine("【完成】已生成 snort-win.conf（改写 " + changed + " 处，HOME_NET=" + homeNet + "）");
                    }
                    else
                    {
                        confPath = Path.Combine(finalDir, "etc\\snort.conf");
                    }
                    confOut = confPath;

                    if (wantNpcap && EnvUtil.NpcapInfo() == null && HasRes("npcap.exe"))
                    {
                        Report("正在安装 Npcap…", 70);
                        string npexe = Path.Combine(Path.GetTempPath(), "npcap_bundle.exe");
                        ExtractTo("npcap.exe", npexe);
                        var psi = new ProcessStartInfo(npexe, "/S /winpcap_mode=yes");
                        psi.UseShellExecute = true;
                        psi.Verb = "runas";
                        using (var p = Process.Start(psi)) { if (p != null) p.WaitForExit(); }
                        Thread.Sleep(3000);
                        log.AppendLine("【完成】Npcap 安装程序已运行");
                    }

                    Report("正在校验配置…", 82);
                    string tail;
                    bool pass = EnvUtil.SnortTest(finalDir, confPath, out tail);
                    log.AppendLine(pass ? "【通过】Snort successfully validated the configuration" : "【未通过】校验失败");
                    log.AppendLine("---------- snort -T 输出（末尾）----------");
                    log.AppendLine(tail);

                    ok = pass;
                    Report(pass ? "安装完成，配置校验通过" : "安装完成，但配置校验未通过", 100);
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    log.AppendLine("【失败】" + error);
                    Report("安装失败", 100);
                }
                finally
                {
                    try { if (tempZip != null && File.Exists(tempZip)) File.Delete(tempZip); } catch { }
                    try { if (tempDir != null && Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
                }

                string d = finalDir;
                string cf = confOut;
                string lg = log.ToString();
                bool success = ok;
                string err = error;
                try
                {
                    BeginInvoke((Action)delegate
                    {
                        busy = false;
                        btnInstall.Enabled = true;
                        btnCheck.Enabled = true;
                        DoCheck();

                        FixedDir = d;
                        FixedConf = cf;

                        var f = new DeployResultForm(d, lg, success, err);
                        f.ShowDialog(this);
                    });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Start();
        }

        private static string FindRoot(string dir)
        {
            if (File.Exists(Path.Combine(dir, "bin\\snort.exe"))) return dir;
            try
            {
                foreach (var d in Directory.GetDirectories(dir))
                {
                    var r = FindRoot(d);
                    if (r != null) return r;
                }
            }
            catch { }
            return null;
        }

        private static void CopyAll(string src, string dst)
        {
            Directory.CreateDirectory(dst);
            foreach (var f in Directory.GetFiles(src))
                File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
            foreach (var d in Directory.GetDirectories(src))
                CopyAll(d, Path.Combine(dst, Path.GetFileName(d)));
        }
    }

    // ---------- 部署结果窗口 ----------
    public class DeployResultForm : Form
    {
        public DeployResultForm(string dir, string log, bool ok, string err)
        {
            Text = ok ? "部署完成" : "部署未完成";
            Width = 820;
            Height = 520;
            StartPosition = FormStartPosition.CenterParent;
            Font = new Font("微软雅黑", 9F);
            MinimizeBox = false;

            var head = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Color.White, Padding = new Padding(16, 10, 16, 8) };
            var t1 = new Label
            {
                Text = ok ? "✔ 部署成功" : "✖ 部署未完成",
                Font = new Font("微软雅黑", 12F, FontStyle.Bold),
                Location = new Point(16, 10),
                AutoSize = true,
                ForeColor = ok ? Color.FromArgb(33, 120, 70) : Color.FromArgb(200, 40, 40)
            };
            var t2 = new Label
            {
                Text = ok
                    ? "安装目录：" + dir + "　　可用 snort-win.conf 直接启动"
                    : "原因：" + (err != null ? err : "未知错误"),
                Location = new Point(16, 38),
                AutoSize = true,
                ForeColor = Color.FromArgb(110, 118, 128)
            };
            head.Controls.AddRange(new Control[] { t1, t2 });

            var tb = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                WordWrap = false,
                Font = new Font("Consolas", 9F),
                Text = log
            };

            var bp = new Panel { Dock = DockStyle.Bottom, Height = 48, Padding = new Padding(16, 10, 16, 8) };
            var bClose = new Button { Text = "关闭", Dock = DockStyle.Right, Width = 88 };
            bClose.Click += delegate { Close(); };
            var bCopy = new Button { Text = "复制报告", Dock = DockStyle.Right, Width = 100 };
            bCopy.Click += delegate { try { Clipboard.SetText(tb.Text); } catch { } };
            var bOpen = new Button { Text = "打开安装目录", Dock = DockStyle.Left, Width = 120 };
            bOpen.Click += delegate { try { Process.Start("explorer.exe", "\"" + dir + "\""); } catch { } };
            bp.Controls.Add(bClose);
            bp.Controls.Add(bCopy);
            bp.Controls.Add(bOpen);

            Controls.Add(tb);
            Controls.Add(bp);
            Controls.Add(head);
        }
    }
}
