using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Windows.Forms;

namespace SnortChs
{
    /// <summary>
    /// 实时曲线：左轴 = 每秒报文数（PPS），右轴 = 每秒告警数。
    /// 数据由主窗口每秒推入一次，保留最近 60 个点。
    /// </summary>
    public class PpsChart : Panel
    {
        public const int Capacity = 60;
        private readonly List<double> pps = new List<double>();
        private readonly List<double> aps = new List<double>();

        /// <summary>是否正在监听（未监听时不画曲线，只显示提示）</summary>
        public bool Monitoring;

        private static readonly Color CPkt = Color.FromArgb(47, 128, 237);
        private static readonly Color CPktFill = Color.FromArgb(36, 47, 128, 237);
        private static readonly Color CAlert = Color.FromArgb(229, 72, 77);
        private static readonly Color CText = Color.FromArgb(60, 66, 76);
        private static readonly Color CDim = Color.FromArgb(130, 138, 148);
        private static readonly Color CGrid = Color.FromArgb(238, 240, 244);

        public PpsChart()
        {
            DoubleBuffered = true;
            BackColor = Color.White;
            ResizeRedraw = true;
        }

        public void Push(double packetsPerSec, double alertsPerSec)
        {
            pps.Add(packetsPerSec < 0 ? 0 : packetsPerSec);
            aps.Add(alertsPerSec < 0 ? 0 : alertsPerSec);
            while (pps.Count > Capacity) pps.RemoveAt(0);
            while (aps.Count > Capacity) aps.RemoveAt(0);
            Invalidate();
        }

        public void Reset()
        {
            pps.Clear();
            aps.Clear();
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

            int pad = 12;
            using (var fTitle = new Font("微软雅黑", 9.5F, FontStyle.Bold))
            using (var fSmall = new Font("微软雅黑", 8F))
            using (var fTiny = new Font("微软雅黑", 7F))
            using (var brText = new SolidBrush(CText))
            using (var brDim = new SolidBrush(CDim))
            using (var brPkt = new SolidBrush(CPkt))
            using (var brAlert = new SolidBrush(CAlert))
            using (var brGrid = new SolidBrush(CGrid))
            using (var brPktFill = new SolidBrush(CPktFill))
            using (var sfFar = new StringFormat { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center })
            using (var sfNear = new StringFormat { Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center })
            {
                g.DrawString("实时速率（60 秒）", fTitle, brText, pad, 2);

                double curPkt = pps.Count > 0 ? pps[pps.Count - 1] : 0;
                double curAlert = aps.Count > 0 ? aps[aps.Count - 1] : 0;
                double maxPkt = pps.Count > 0 ? pps.Max() : 0;

                string now = string.Format("{0:N0} 包/秒 · 峰 {1:N0} · {2:N0} 告警/秒", curPkt, maxPkt, curAlert);
                var box = new RectangleF(pad + 100, 1, Width - pad * 2 - 100, 16);
                if (box.Width > 40) g.DrawString(now, fTiny, Monitoring ? brDim : brDim, box, sfFar);

                // 绘图区
                int left = pad + 40;
                int right = Width - pad - 34;
                int top = 26;
                int bottom = Height - 18;
                if (right - left < 40 || bottom - top < 20) return;

                for (int i = 0; i <= 3; i++)
                {
                    int y = top + (bottom - top) * i / 3;
                    g.FillRectangle(brGrid, left, y, right - left, 1);
                }

                if (!Monitoring || pps.Count == 0)
                {
                    string tip = Monitoring ? "等待数据…" : "未监听：点『开始监听』后开始统计";
                    var ts = g.MeasureString(tip, fSmall);
                    g.DrawString(tip, fSmall, brDim, left + (right - left - ts.Width) / 2, top + (bottom - top) / 2 - 8);
                    g.DrawString("0", fTiny, brDim, left - 6, bottom - 8, sfFar);
                    return;
                }

                double yMaxPkt = Math.Max(maxPkt, 10);
                double yMaxAlert = Math.Max(aps.Count > 0 ? aps.Max() : 0, 2);

                // 左轴：报文/秒（右对齐到图区左侧）
                var leftAxis = new RectangleF(0, top - 8, left - 4, 14);
                g.DrawString(((int)yMaxPkt).ToString("N0"), fTiny, brDim, leftAxis, sfFar);
                g.DrawString("0", fTiny, brDim, new RectangleF(0, bottom - 7, left - 4, 14), sfFar);
                // 右轴：告警/秒
                g.DrawString(((int)yMaxAlert).ToString(), fTiny, brDim, new RectangleF(right + 4, top - 8, 28, 14), sfNear);
                g.DrawString("0", fTiny, brDim, new RectangleF(right + 4, bottom - 7, 28, 14), sfNear);

                float step = (float)(right - left) / (Capacity - 1);
                int start = Capacity - pps.Count;

                // 报文曲线（带浅色填充）
                var pts = new PointF[pps.Count];
                for (int i = 0; i < pps.Count; i++)
                {
                    float x = left + step * (start + i);
                    float y = (float)(bottom - (bottom - top) * (pps[i] / yMaxPkt));
                    pts[i] = new PointF(x, y);
                }
                if (pts.Length > 1)
                {
                    var area = new PointF[pts.Length + 2];
                    Array.Copy(pts, area, pts.Length);
                    area[pts.Length] = new PointF(pts[pts.Length - 1].X, bottom);
                    area[pts.Length + 1] = new PointF(pts[0].X, bottom);
                    g.FillPolygon(brPktFill, area);
                    using (var pen = new Pen(CPkt, 1.6f))
                        g.DrawLines(pen, pts);
                }
                else if (pts.Length == 1)
                {
                    g.FillEllipse(brPkt, pts[0].X - 2, pts[0].Y - 2, 4, 4);
                }

                // 告警曲线（细红线，按右轴比例）
                var apts = new PointF[aps.Count];
                for (int i = 0; i < aps.Count; i++)
                {
                    float x = left + step * (start + i);
                    float y = (float)(bottom - (bottom - top) * (aps[i] / yMaxAlert));
                    apts[i] = new PointF(x, y);
                }
                if (apts.Length > 1)
                {
                    using (var pen = new Pen(CAlert, 1.2f))
                        g.DrawLines(pen, apts);
                }

                // 图例（图区左上角内）
                g.FillRectangle(brPkt, left + 6, top + 5, 7, 7);
                g.DrawString("包", fTiny, brDim, left + 16, top + 2);
                g.FillRectangle(brAlert, left + 34, top + 5, 7, 7);
                g.DrawString("告警", fTiny, brDim, left + 44, top + 2);

                g.DrawString("-60 秒", fTiny, brDim, left, bottom + 1);
                var nowText = "现在";
                g.DrawString(nowText, fTiny, brDim, right - g.MeasureString(nowText, fTiny).Width, bottom + 1);
            }
        }
    }

    /// <summary>告警目标端口 TOP5 横条图</summary>
    public class TopPortsChart : Panel
    {
        public Dictionary<int, int> Counts = new Dictionary<int, int>();
        public Dictionary<int, string> Names;

        private static readonly Color[] CBars = new Color[] {
            Color.FromArgb(229, 72, 77),
            Color.FromArgb(242, 153, 74),
            Color.FromArgb(47, 128, 237),
            Color.FromArgb(155, 81, 224),
            Color.FromArgb(120, 144, 156)
        };
        private static readonly Color CText = Color.FromArgb(60, 66, 76);
        private static readonly Color CDim = Color.FromArgb(130, 138, 148);
        private static readonly Color CTrack = Color.FromArgb(240, 242, 246);

        public TopPortsChart()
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

            int pad = 12;
            using (var fTitle = new Font("微软雅黑", 9.5F, FontStyle.Bold))
            using (var fSmall = new Font("微软雅黑", 8F))
            using (var fTiny = new Font("微软雅黑", 7F))
            using (var fPort = new Font("Consolas", 9.5F, FontStyle.Bold))
            using (var brText = new SolidBrush(CText))
            using (var brDim = new SolidBrush(CDim))
            using (var brTrack = new SolidBrush(CTrack))
            using (var brWhite = new SolidBrush(Color.White))
            using (var sfFar = new StringFormat { Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
            using (var sfNear = new StringFormat { Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center })
            {
                g.DrawString("端口 TOP5（告警目标端口）", fTitle, brText, pad, 2);

                var top = Counts.OrderByDescending(k => k.Value).Take(5).ToList();
                if (top.Count == 0)
                {
                    g.DrawString("暂无告警数据", fSmall, brDim, pad, 26);
                    return;
                }
                int max = Math.Max(1, top[0].Value);
                int svcLeft = pad + 34;
                int svcWidth = 80;
                int trackLeft = svcLeft + svcWidth + 6;
                int trackRight = Width - pad - 48;
                int rowTop = 24;
                int rowH = 15;
                for (int i = 0; i < top.Count; i++)
                {
                    int y = rowTop + i * 22;
                    int port = top[i].Key;
                    int cnt = top[i].Value;
                    var c = CBars[i % CBars.Length];

                    using (var brPort = new SolidBrush(c))
                        g.DrawString(port.ToString(), fPort, brPort, pad - 2, y - 1);

                    string svc = "";
                    if (Names != null) Names.TryGetValue(port, out svc);
                    if (string.IsNullOrEmpty(svc)) svc = "未知服务";
                    if (svc.Length > 7) svc = svc.Substring(0, 7) + "…";
                    g.DrawString(svc, fTiny, brDim, new RectangleF(svcLeft, y - 1, svcWidth, rowH + 2), sfNear);

                    var track = new Rectangle(trackLeft, y, Math.Max(20, trackRight - trackLeft), rowH);
                    g.FillRectangle(brTrack, track);
                    int w = (int)Math.Round(track.Width * (double)cnt / max);
                    if (w > 0)
                    {
                        using (var brBar = new SolidBrush(c))
                            g.FillRectangle(brBar, trackLeft, y, w, rowH);
                    }

                    string cs = cnt + " 次";
                    g.DrawString(cs, fSmall, brText, new RectangleF(trackRight + 2, y - 1, 46, rowH), sfFar);
                }
            }
        }
    }
}
