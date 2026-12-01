// Windows：注册与 egress-guard（src/win/netwatch.rs）相同的三种 IP Helper 通知，记录每一条（egress-guard 对每一条都会当作网络变化）。
using System;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;

public static class NetMon {
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void Cb(IntPtr ctx, IntPtr row, int type);
    [DllImport("iphlpapi.dll")] static extern int NotifyIpInterfaceChange(ushort family, Cb cb, IntPtr ctx, byte initial, out IntPtr handle);
    [DllImport("iphlpapi.dll")] static extern int NotifyUnicastIpAddressChange(ushort family, Cb cb, IntPtr ctx, byte initial, out IntPtr handle);
    [DllImport("iphlpapi.dll")] static extern int NotifyRouteChange2(ushort family, Cb cb, IntPtr ctx, byte initial, out IntPtr handle);
    static Cb ci, ca, cr;
    static StreamWriter w;
    static readonly object l = new object();

    static void Log(string kind, int type, int ifIndex, string detail) {
        double t = (DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds;
        lock (l) {
            w.WriteLine(string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0:F3}\t{1}\t{2}\t{3}\t{4}", t, kind, type, ifIndex, detail));
        }
    }

    static string Sa(IntPtr p) {
        int fam = (ushort)Marshal.ReadInt16(p);
        if (fam == 2) { byte[] b = new byte[4]; Marshal.Copy(p + 4, b, 0, 4); return new IPAddress(b).ToString(); }
        if (fam == 23) { byte[] b = new byte[16]; Marshal.Copy(p + 8, b, 0, 16); return new IPAddress(b).ToString(); }
        return "fam" + fam;
    }

    public static void Start(string path) {
        w = new StreamWriter(path, true);
        w.AutoFlush = true;
        ci = (ctx, row, type) => {
            try { Log("iface", type, row == IntPtr.Zero ? -1 : Marshal.ReadInt32(row + 16), row == IntPtr.Zero ? "" : "fam=" + Marshal.ReadInt16(row)); } catch (Exception e) { Log("iface", type, -2, e.Message); }
        };
        ca = (ctx, row, type) => {
            try {
                Log("addr", type, row == IntPtr.Zero ? -1 : Marshal.ReadInt32(row + 40), row == IntPtr.Zero ? "" :
                    Sa(row) + " valid=" + (uint)Marshal.ReadInt32(row + 52) + " pref=" + (uint)Marshal.ReadInt32(row + 56) + " dad=" + Marshal.ReadInt32(row + 64));
            } catch (Exception e) { Log("addr", type, -2, e.Message); }
        };
        cr = (ctx, row, type) => {
            try {
                Log("route", type, row == IntPtr.Zero ? -1 : Marshal.ReadInt32(row + 8), row == IntPtr.Zero ? "" :
                    Sa(row + 12) + "/" + Marshal.ReadByte(row + 40) + " via " + Sa(row + 44) + " metric=" + Marshal.ReadInt32(row + 84) + " proto=" + Marshal.ReadInt32(row + 88) + " valid=" + (uint)Marshal.ReadInt32(row + 76));
            } catch (Exception e) { Log("route", type, -2, e.Message); }
        };
        IntPtr h;
        Check(NotifyIpInterfaceChange(0, ci, IntPtr.Zero, 0, out h));
        Check(NotifyUnicastIpAddressChange(0, ca, IntPtr.Zero, 0, out h));
        Check(NotifyRouteChange2(0, cr, IntPtr.Zero, 0, out h));
    }

    static void Check(int r) { if (r != 0) throw new Exception("注册通知失败 " + r); }
}
