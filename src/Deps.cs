using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SnortChs
{
    // ==================== 依赖项 ====================
    public class DepItem
    {
        public string Key;              // dotnet / npcap / snort
        public string Name;             // 显示名
        public bool Installed;
        public string Detail;           // 已安装时的版本/位置
        public bool CanAutoInstall;     // 是否支持自动安装
    }

    public static class DepScanner
    {
        public static List<DepItem> Scan(string snortDir)
        {
            var list = new List<DepItem>();

            var d = new DepItem { Key = "dotnet", Name = ".NET Framework 4.8", CanAutoInstall = false };
            string dv = DotNetVersion();
            d.Installed = dv != null;
            d.Detail = dv != null ? "已安装 " + dv : "未安装";
            list.Add(d);

            var n = new DepItem { Key = "npcap", Name = "Npcap 抓包驱动", CanAutoInstall = true };
            string np = EnvUtil.NpcapInfo();
            n.Installed = np != null;
            n.Detail = np != null ? np : "未安装";
            list.Add(n);

            var s = new DepItem { Key = "snort", Name = "Snort 2.9", CanAutoInstall = true };
            string exe = string.IsNullOrEmpty(snortDir) ? null : Path.Combine(snortDir, "bin\\snort.exe");
            bool has = exe != null && File.Exists(exe);
            if (!has)
            {
                // 再扫几个常见位置
                string[] guess = { @"C:\Snort", @"D:\Snort", @"C:\IDS\Snort",
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Snort") };
                foreach (var g in guess)
                {
                    if (File.Exists(Path.Combine(g, "bin\\snort.exe"))) { has = true; snortDir = g; break; }
                }
            }
            s.Installed = has;
            s.Detail = has ? "已安装 " + snortDir : "未安装";
            list.Add(s);

            return list;
        }

        public static string DotNetVersion()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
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
                    if (r >= 393295) return "4.6";
                    if (r >= 379893) return "4.5.2";
                    if (r >= 378675) return "4.5.1";
                    if (r >= 378389) return "4.5";
                    return "4.x（Release=" + r + "）";
                }
            }
            catch { return null; }
        }
    }

    // ==================== Npcap 下载/静默安装 ====================
    public static class NpcapInstaller
    {
        public const string Url = "https://npcap.com/dist/npcap-1.82.exe";

        public static string InstallerPath
        {
            get { return Path.Combine(Path.GetTempPath(), "npcap-1.82.exe"); }
        }

        /// <summary>下载（若本地已有则复用）并静默安装</summary>
        public static bool EnsureInstalled(out string err, Action<string> progress)
        {
            err = null;
            string exe = InstallerPath;
            try
            {
                if (!File.Exists(exe) || new FileInfo(exe).Length < 500 * 1024)
                {
                    if (progress != null) progress("正在下载 Npcap 安装包…");
                    var dir = Path.GetDirectoryName(exe);
                    if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    using (var wc = new WebClient())
                    {
                        wc.Headers.Add("User-Agent", "Mozilla/5.0");
                        wc.DownloadFile(Url, exe);
                    }
                    if (!File.Exists(exe) || new FileInfo(exe).Length < 500 * 1024)
                    {
                        err = "下载的安装包不完整。";
                        return false;
                    }
                }

                if (progress != null) progress("正在静默安装 Npcap（如弹出 UAC 请点【是】）…");
                var psi = new ProcessStartInfo(exe, "/S /winpcap_mode=yes");
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                using (var p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit();
                }

                // 最多等 8 秒让驱动注册完成
                for (int i = 0; i < 8; i++)
                {
                    if (EnvUtil.NpcapInfo() != null) return true;
                    Thread.Sleep(1000);
                }
                err = "安装程序已运行结束，但未检测到 Npcap。";
                return false;
            }
            catch (System.ComponentModel.Win32Exception wex)
            {
                err = wex.NativeErrorCode == 1223 ? "已取消管理员授权。" : wex.Message;
                return false;
            }
            catch (Exception ex)
            {
                err = ex.Message;
                return false;
            }
        }
    }

    // ==================== Snort zip 安装 ====================
    public static class SnortZipInstaller
    {
        public static bool InstallFromZip(string zipPath, string targetDir, out string err)
        {
            err = null;
            string tmp = Path.Combine(Path.GetTempPath(), "snortunzip_" + DateTime.Now.Ticks.ToString());
            try
            {
                Directory.CreateDirectory(tmp);
                ZipFile.ExtractToDirectory(zipPath, tmp);

                string root = FindRoot(tmp);
                if (root == null) { err = "压缩包里没有找到 bin\\snort.exe。"; return false; }

                Directory.CreateDirectory(targetDir);
                CopyAll(root, targetDir);

                if (!File.Exists(Path.Combine(targetDir, "bin\\snort.exe")))
                {
                    err = "解压后未找到 bin\\snort.exe。";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                err = ex.Message;
                return false;
            }
            finally
            {
                try { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); } catch { }
            }
        }

        private static string FindRoot(string dir)
        {
            if (File.Exists(Path.Combine(dir, "bin\\snort.exe"))) return dir;
            try
            {
                foreach (var d in Directory.GetDirectories(dir))
                {
                    string r = FindRoot(d);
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

    // ==================== Snort 报错中文化 ====================
    public static class SnortErrorZh
    {
        /// <summary>只返回一条中文错误描述，不附带任何建议</summary>
        public static string Translate(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "未知错误。";
            var lines = raw.Replace("\r", "").Split('\n')
                .Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
            if (lines.Count == 0) return "未知错误。";

            string key = lines.FirstOrDefault(x => x.IndexOf("Fatal Error", StringComparison.OrdinalIgnoreCase) >= 0);
            if (key == null) key = lines.FirstOrDefault(x => x.IndexOf("ERROR", StringComparison.OrdinalIgnoreCase) >= 0);
            if (key == null) key = lines[lines.Count - 1];

            return Map(key);
        }

        private static string Map(string s)
        {
            if (s.IndexOf("Illegal byte sequence", StringComparison.OrdinalIgnoreCase) >= 0)
                return "路径中含中文，Snort 无法解析该路径。";
            if (s.IndexOf("Unknown preprocessor", StringComparison.OrdinalIgnoreCase) >= 0)
                return "配置里使用了当前版本已移除的预处理器。";
            if (s.IndexOf("Could not stat dynamic module path", StringComparison.OrdinalIgnoreCase) >= 0)
                return "动态库目录无法访问，通常是路径含中文。";
            if (s.IndexOf("Missing/incorrect dynamic engine", StringComparison.OrdinalIgnoreCase) >= 0)
                return "动态引擎库路径写法不正确。";
            if (Regex.IsMatch(s, @"Failed to load[^\r\n]*:\s*126"))
                return "动态库缺少依赖，加载失败。";
            if (s.IndexOf("Failed to load", StringComparison.OrdinalIgnoreCase) >= 0)
                return "动态库加载失败。";
            if (s.IndexOf("No such file or directory", StringComparison.OrdinalIgnoreCase) >= 0
                || s.IndexOf("Unable to open", StringComparison.OrdinalIgnoreCase) >= 0
                || s.IndexOf("No such file", StringComparison.OrdinalIgnoreCase) >= 0)
                return "文件不存在或无法打开。";
            if (s.IndexOf("Permission denied", StringComparison.OrdinalIgnoreCase) >= 0)
                return "权限不足。";
            if (s.IndexOf("Can't acquire", StringComparison.OrdinalIgnoreCase) >= 0)
                return "网卡打开失败，可能被占用或权限不足。";
            if (s.IndexOf("pcap", StringComparison.OrdinalIgnoreCase) >= 0
                && (s.IndexOf("DAQ", StringComparison.OrdinalIgnoreCase) >= 0 || s.IndexOf("open", StringComparison.OrdinalIgnoreCase) >= 0))
                return "找不到可用的抓包驱动（Npcap 未安装或未启用兼容模式）。";
            if (s.IndexOf("Config file", StringComparison.OrdinalIgnoreCase) >= 0)
                return "配置文件无法加载。";
            if (s.IndexOf("Rule", StringComparison.OrdinalIgnoreCase) >= 0
                && s.IndexOf("error", StringComparison.OrdinalIgnoreCase) >= 0)
                return "规则文件解析失败。";
            if (s.IndexOf("Out of memory", StringComparison.OrdinalIgnoreCase) >= 0)
                return "内存不足。";
            return s;
        }
    }

    // ==================== Snort 安装对话框 ====================
    public class SnortInstallForm : Form
    {
        public int Choice;   // 0 取消 / 1 打开下载页 / 2 选择本地 zip

        public SnortInstallForm(string targetDir)
        {
            Text = "安装 Snort 2.9";
            Width = 540;
            Height = 250;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            Font = new Font("微软雅黑", 9F);
            BackColor = Color.White;

            var lbl = new Label
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(18, 16, 18, 8),
                Text = "Snort 官方已停止提供 Windows 安装包，无法直接下载。\n\n"
                     + "方式一：打开官网下载页，自行获取 2.9.x 的 Windows 压缩包；\n"
                     + "方式二：如果已有 zip 包，直接选择，本程序自动解压到：\n"
                     + targetDir
            };

            var bar = new Panel { Dock = DockStyle.Bottom, Height = 54, Padding = new Padding(14, 12, 14, 12) };
            var bOpen = new Button { Text = "打开下载页", Dock = DockStyle.Right, Width = 108, Height = 30 };
            bOpen.Click += delegate { Choice = 1; Close(); };
            var bZip = new Button { Text = "选择本地 zip 安装", Dock = DockStyle.Right, Width = 150, Height = 30 };
            bZip.Click += delegate { Choice = 2; Close(); };
            var bCancel = new Button { Text = "取消", Dock = DockStyle.Right, Width = 84, Height = 30 };
            bCancel.Click += delegate { Choice = 0; Close(); };

            bar.Controls.Add(bCancel);
            bar.Controls.Add(bZip);
            bar.Controls.Add(bOpen);

            Controls.Add(lbl);
            Controls.Add(bar);
        }
    }
}
