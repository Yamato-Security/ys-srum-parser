// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
// Generates the ESE log-replay test fixtures with Windows' own ESE (esent.dll).
//
// Every scenario creates (or re-attaches) a database with logging on, runs a deterministic
// workload through the documented JET API and then, unless the scenario says otherwise, kills its
// own process with TerminateProcess, so the database is left in "Dirty Shutdown" state with the
// transaction logs and checkpoint as Windows left them. An in-memory model tracks what was
// committed; it is written as expected-dump.jsonl and compared later with a dump of the database
// that `esentutl /r` recovered.
//
// Build (Windows, .NET Framework 4.x, C# 5):
//   csc /nologo /optimize+ /platform:x64 /out:EseReplayGen.exe EseReplayGen.cs
// Usage:
//   EseReplayGen.exe list
//   EseReplayGen.exe run  <scenario> <dirty-dir> <meta-dir> [engine-format-version]
//   EseReplayGen.exe dump <scenario> <database> <out.jsonl> <work-dir>

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace EseReplayGen
{
    [StructLayout(LayoutKind.Sequential)]
    public struct JET_COLUMNDEF
    {
        public uint cbStruct;
        public uint columnid;
        public uint coltyp;
        public ushort wCountry;
        public ushort langid;
        public ushort cp;
        public ushort wCollate;
        public uint cbMax;
        public uint grbit;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JET_SETINFO
    {
        public uint cbStruct;
        public uint ibLongValue;
        public uint itagSequence;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JET_RETINFO
    {
        public uint cbStruct;
        public uint ibLongValue;
        public uint itagSequence;
        public uint columnidNextTagged;
    }

    static class N
    {
        const string D = "esent.dll";
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetSetSystemParameterW(ref IntPtr inst, IntPtr sesid, uint paramid, IntPtr lParam, string sz);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetGetSystemParameterW(IntPtr inst, IntPtr sesid, uint paramid, ref IntPtr lParam, StringBuilder sz, uint cbMax);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetCreateInstance2W(out IntPtr inst, string name, string display, uint grbit);
        [DllImport(D)] public static extern int JetInit(ref IntPtr inst);
        [DllImport(D)] public static extern int JetTerm2(IntPtr inst, uint grbit);
        [DllImport(D)] public static extern int JetStopServiceInstance2(IntPtr inst, uint grbit);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetBeginSessionW(IntPtr inst, out IntPtr sesid, string user, string pwd);
        [DllImport(D)] public static extern int JetEndSession(IntPtr sesid, uint grbit);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetCreateDatabase2W(IntPtr sesid, string file, uint cpgMax, out uint dbid, uint grbit);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetAttachDatabase2W(IntPtr sesid, string file, uint cpgMax, uint grbit);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetOpenDatabaseW(IntPtr sesid, string file, string connect, out uint dbid, uint grbit);
        [DllImport(D)] public static extern int JetCloseDatabase(IntPtr sesid, uint dbid, uint grbit);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetDetachDatabaseW(IntPtr sesid, string file);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetCreateTableW(IntPtr sesid, uint dbid, string name, uint pages, uint density, out IntPtr tableid);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetAddColumnW(IntPtr sesid, IntPtr tableid, string name, ref JET_COLUMNDEF def, byte[] pvDefault, uint cbDefault, out uint columnid);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetCreateIndexW(IntPtr sesid, IntPtr tableid, string name, uint grbit, string key, uint cbKey, uint density);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetOpenTableW(IntPtr sesid, uint dbid, string name, IntPtr pv, uint cb, uint grbit, out IntPtr tableid);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetGetTableColumnInfoW(IntPtr sesid, IntPtr tableid, string column, ref JET_COLUMNDEF def, uint cb, uint infoLevel);
        [DllImport(D)] public static extern int JetCloseTable(IntPtr sesid, IntPtr tableid);
        [DllImport(D)] public static extern int JetBeginTransaction(IntPtr sesid);
        [DllImport(D)] public static extern int JetCommitTransaction(IntPtr sesid, uint grbit);
        [DllImport(D)] public static extern int JetRollback(IntPtr sesid, uint grbit);
        [DllImport(D)] public static extern int JetPrepareUpdate(IntPtr sesid, IntPtr tableid, uint prep);
        [DllImport(D)] public static extern int JetSetColumn(IntPtr sesid, IntPtr tableid, uint columnid, byte[] pv, uint cb, uint grbit, ref JET_SETINFO si);
        [DllImport(D)] public static extern int JetUpdate(IntPtr sesid, IntPtr tableid, IntPtr pvBookmark, uint cb, IntPtr pcbActual);
        [DllImport(D)] public static extern int JetDelete(IntPtr sesid, IntPtr tableid);
        [DllImport(D)] public static extern int JetMove(IntPtr sesid, IntPtr tableid, int cRow, uint grbit);
        [DllImport(D)] public static extern int JetMakeKey(IntPtr sesid, IntPtr tableid, byte[] pv, uint cb, uint grbit);
        [DllImport(D)] public static extern int JetSeek(IntPtr sesid, IntPtr tableid, uint grbit);
        [DllImport(D, CharSet = CharSet.Unicode)] public static extern int JetSetCurrentIndex2W(IntPtr sesid, IntPtr tableid, string index, uint grbit);
        [DllImport(D)] public static extern int JetRetrieveColumn(IntPtr sesid, IntPtr tableid, uint columnid, byte[] pv, uint cb, out uint cbActual, uint grbit, ref JET_RETINFO ri);
        [DllImport(D)] public static extern int JetEscrowUpdate(IntPtr sesid, IntPtr tableid, uint columnid, byte[] pv, uint cbMax, IntPtr pvOld, uint cbOldMax, IntPtr pcbOldActual, uint grbit);
    }

    // ESE extends some files with SetFileValidData when the process may use SeManageVolumePrivilege,
    // which leaves whatever the disk held before in the unwritten part (seen in <base>tmp.log). The
    // generator removes the privilege from its own token first, so NTFS zero-fills instead.
    static class Priv
    {
        [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Lo; public int Hi; }
        [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attr; }
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        public static int Remove(string name)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008 /*ADJUST_PRIVILEGES | QUERY*/, out token)) return Marshal.GetLastWin32Error();
            try
            {
                LUID luid;
                if (!LookupPrivilegeValueW(null, name, out luid)) return Marshal.GetLastWin32Error();
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.Count = 1; tp.Luid = luid; tp.Attr = 0x4 /*SE_PRIVILEGE_REMOVED*/;
                if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return Marshal.GetLastWin32Error();
                return Marshal.GetLastWin32Error();   // 0, or 1300 when the token did not hold it
            }
            finally { CloseHandle(token); }
        }
    }

    public class EseError : Exception
    {
        public int Err;
        public EseError(int err, string what) : base(what + " failed with JET error " + err) { Err = err; }
    }

    // ---------------------------------------------------------------- constants

    static class K
    {
        public const uint Bit = 1, U8 = 2, I16 = 3, I32 = 4, Cur = 5, F32 = 6, F64 = 7, DT = 8, Bin = 9, Text = 10,
            LBin = 11, LText = 12, U32 = 14, I64 = 15, Guid = 16, U16 = 17;

        public const uint Fixed = 0x1, Tagged = 0x2, NotNull = 0x4, AutoInc = 0x10, MV = 0x400, Escrow = 0x800;

        public const uint IdxUnique = 0x1, IdxPrimary = 0x2, IdxDisallowNull = 0x4, IdxIgnoreNull = 0x8, IdxIgnoreAnyNull = 0x20;

        public const uint SetAppendLV = 0x1, SetOverwriteLV = 0x4, SetSizeLV = 0x8, SetZeroLength = 0x20, SetSeparateLV = 0x40;

        public const int WrnColumnNull = 1004, WrnBufferTruncated = 1006, ErrNoCurrentRecord = -1603;

        public static string TypeName(uint t)
        {
            switch (t)
            {
                case Bit: return "Bit";
                case U8: return "UnsignedByte";
                case I16: return "Short";
                case I32: return "Long";
                case Cur: return "Currency";
                case F32: return "IEEESingle";
                case F64: return "IEEEDouble";
                case DT: return "DateTime";
                case Bin: return "Binary";
                case Text: return "Text";
                case LBin: return "LongBinary";
                case LText: return "LongText";
                case U32: return "UnsignedLong";
                case I64: return "LongLong";
                case Guid: return "GUID";
                case U16: return "UnsignedShort";
            }
            return "coltyp" + t;
        }
    }

    // ---------------------------------------------------------------- schema

    public class Col
    {
        public string Name;
        public uint Type;
        public uint Grbit;
        public uint CbMax;
        public ushort Cp;
        public byte[] Def;
        public uint Id;
        public bool MV { get { return (Grbit & K.MV) != 0; } }
    }

    public class Idx
    {
        public string Name;
        public string Key;
        public uint Grbit;
    }

    public class Tbl
    {
        public string Name;
        public List<Col> Cols = new List<Col>();
        public List<Idx> Idxs = new List<Idx>();
        public string KeyCol;
        public string KeyIdx;
        public string AutoInc;

        public Tbl(string name) { Name = name; }

        public Tbl Add(string name, uint type, uint grbit = 0, uint cbMax = 0, ushort cp = 0, byte[] def = null)
        {
            Col c = new Col();
            c.Name = name; c.Type = type; c.Grbit = grbit; c.CbMax = cbMax; c.Cp = cp; c.Def = def;
            if ((grbit & K.AutoInc) != 0) AutoInc = name;
            Cols.Add(c);
            return this;
        }

        // key: "+A;-B" (column names with a direction), converted to ESE's double-NUL terminated form.
        public Tbl Index(string name, string key, uint grbit)
        {
            Idx i = new Idx();
            i.Name = name; i.Key = key; i.Grbit = grbit;
            Idxs.Add(i);
            return this;
        }

        public Tbl Keyed(string col, string idx)
        {
            KeyCol = col; KeyIdx = idx;
            return this;
        }

        public Col C(string name)
        {
            foreach (Col c in Cols) if (c.Name == name) return c;
            throw new Exception("no column " + name + " in " + Name);
        }
    }

    // ---------------------------------------------------------------- model of committed state

    public class Model
    {
        public Dictionary<string, Dictionary<string, Dictionary<string, object>>> T =
            new Dictionary<string, Dictionary<string, Dictionary<string, object>>>();
        public SortedDictionary<string, int> Ops = new SortedDictionary<string, int>(StringComparer.Ordinal);

        public Dictionary<string, Dictionary<string, object>> Tab(string name)
        {
            Dictionary<string, Dictionary<string, object>> t;
            if (!T.TryGetValue(name, out t)) { t = new Dictionary<string, Dictionary<string, object>>(); T[name] = t; }
            return t;
        }

        public Model Clone()
        {
            Model m = new Model();
            foreach (var kv in T)
            {
                var t = new Dictionary<string, Dictionary<string, object>>(kv.Value.Count);
                foreach (var r in kv.Value) t[r.Key] = new Dictionary<string, object>(r.Value);
                m.T[kv.Key] = t;
            }
            foreach (var kv in Ops) m.Ops[kv.Key] = kv.Value;
            return m;
        }
    }

    public class Op
    {
        public const int Set = 0, MvAppend = 1, MvReplace = 2, MvRemove = 3, LvAppend = 4, LvOverwrite = 5, LvSetSize = 6;
        public int Kind;
        public byte[] V;
        public int I;
        public int Off;
        public uint Grbit;

        public static Op S(byte[] v) { Op o = new Op(); o.Kind = Set; o.V = v; return o; }
        public static Op Null() { Op o = new Op(); o.Kind = Set; return o; }
        public static Op Sep(byte[] v) { Op o = new Op(); o.Kind = Set; o.V = v; o.Grbit = K.SetSeparateLV; return o; }
        public static Op MvAdd(byte[] v) { Op o = new Op(); o.Kind = MvAppend; o.V = v; return o; }
        public static Op MvSet(int itag, byte[] v) { Op o = new Op(); o.Kind = MvReplace; o.I = itag; o.V = v; return o; }
        public static Op MvDel(int itag) { Op o = new Op(); o.Kind = MvRemove; o.I = itag; return o; }
        public static Op LvApp(byte[] v) { Op o = new Op(); o.Kind = LvAppend; o.V = v; return o; }
        public static Op LvOw(int off, byte[] v) { Op o = new Op(); o.Kind = LvOverwrite; o.Off = off; o.V = v; return o; }
        public static Op LvSize(int n) { Op o = new Op(); o.Kind = LvSetSize; o.I = n; return o; }
    }

    public class Sess
    {
        public string Name;
        public IntPtr Id;
        public uint Dbid;
        public bool Tracked;
        public int Level;
        public Stack<Model> Snaps = new Stack<Model>();
        public Dictionary<string, IntPtr> Tabs = new Dictionary<string, IntPtr>();
    }

    // ---------------------------------------------------------------- deterministic RNG (splitmix64)

    public class Rng
    {
        ulong s;
        public Rng(ulong seed) { s = seed; }
        public ulong Next()
        {
            unchecked
            {
                s += 0x9E3779B97F4A7C15UL;
                ulong z = s;
                z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
                z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
                return z ^ (z >> 31);
            }
        }
        public int Int(int max) { return max <= 1 ? 0 : (int)(Next() % (ulong)max); }
        public int Range(int lo, int hiExclusive) { return lo + Int(hiExclusive - lo); }
        public bool Pct(int p) { return Int(100) < p; }
        public byte[] Bytes(int n) { byte[] b = new byte[n]; for (int i = 0; i < n; i++) b[i] = (byte)Next(); return b; }
        public void Shuffle<T>(List<T> l)
        {
            for (int i = l.Count - 1; i > 0; i--) { int j = Int(i + 1); T t = l[i]; l[i] = l[j]; l[j] = t; }
        }
    }

    // ---------------------------------------------------------------- value helpers

    static class V
    {
        public static byte[] I32(int v) { return BitConverter.GetBytes(v); }
        public static byte[] U32(uint v) { return BitConverter.GetBytes(v); }
        public static byte[] I64(long v) { return BitConverter.GetBytes(v); }
        public static byte[] I16(short v) { return BitConverter.GetBytes(v); }
        public static byte[] U16(ushort v) { return BitConverter.GetBytes(v); }
        public static byte[] U8(int v) { return new byte[] { (byte)v }; }
        public static byte[] Bit(bool b) { return new byte[] { b ? (byte)0xFF : (byte)0 }; }
        public static byte[] F64(double d) { return BitConverter.GetBytes(d); }
        public static readonly DateTime Epoch = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public static byte[] DT(long seconds) { return BitConverter.GetBytes(Epoch.AddSeconds(seconds).ToOADate()); }
        public static byte[] TU(string s) { return Encoding.Unicode.GetBytes(s); }
        public static byte[] TA(string s) { return Encoding.ASCII.GetBytes(s); }
        public static int ToI32(byte[] b) { return BitConverter.ToInt32(b, 0); }
        public static long ToI64(byte[] b) { return BitConverter.ToInt64(b, 0); }

        static readonly string[] WordList = {
            "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo",
            "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform", "victor",
            "whiskey", "xray", "yankee", "zulu", "replay", "journal", "checkpoint", "generation", "page", "split",
            "merge", "escrow", "cursor", "bookmark", "café", "Größe", "naïve", "日本語",
            "テスト", "ログ", "Ωmega", "журнал" };

        public static string Words(Rng r, int maxChars, bool unicode)
        {
            StringBuilder sb = new StringBuilder();
            for (int guard = 0; guard < 1000; guard++)
            {
                string w = WordList[r.Int(WordList.Length)];
                if (!unicode && w.Any(ch => ch > 0x7E)) continue;
                if (sb.Length + w.Length + 1 > maxChars) break;
                if (sb.Length > 0) sb.Append(' ');
                sb.Append(w);
            }
            if (sb.Length == 0) sb.Append("x");
            return sb.ToString();
        }

        // Compressible but not constant: a repeated label with a random byte every 16 bytes.
        public static byte[] Payload(Rng r, int n, int tag)
        {
            byte[] b = new byte[n];
            string s = "payload-" + tag.ToString(CultureInfo.InvariantCulture) + "-";
            for (int i = 0; i < n; i++) b[i] = (byte)s[i % s.Length];
            for (int i = 0; i < n; i += 16) b[i] = (byte)r.Next();
            return b;
        }

        // Long-value content that names its owner, version and offset every 32 bytes, so a misplaced
        // chunk is visible in a hex dump.
        public static byte[] Lv(int id, int ver, int len)
        {
            byte[] b = new byte[len];
            for (int i = 0; i < len; i += 32)
            {
                string line = string.Format(CultureInfo.InvariantCulture, "LV{0:D6}v{1:D3}@{2:D9}", id, ver, i).PadRight(31, '.') + "\n";
                for (int j = 0; j < 32 && i + j < len; j++) b[i + j] = (byte)line[j];
            }
            return b;
        }

        public static string LvText(int id, int ver, int chars)
        {
            StringBuilder sb = new StringBuilder();
            while (sb.Length < chars)
                sb.AppendFormat(CultureInfo.InvariantCulture, "文書 {0} v{1} @{2}; ", id, ver, sb.Length);
            return sb.ToString(0, chars);
        }

        public static string Hex(byte[] b)
        {
            StringBuilder sb = new StringBuilder(b.Length * 2);
            foreach (byte x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        public static byte[] FromHex(string h)
        {
            byte[] b = new byte[h.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = byte.Parse(h.Substring(i * 2, 2), NumberStyles.HexNumber);
            return b;
        }

        public static string Sha256(byte[] b)
        {
            using (var h = System.Security.Cryptography.SHA256.Create()) return Hex(h.ComputeHash(b));
        }
    }

    // ---------------------------------------------------------------- JSON / canonical value encoding

    static class J
    {
        public static string Str(string s)
        {
            StringBuilder sb = new StringBuilder("\"");
            foreach (char ch in s)
            {
                if (ch == '"') sb.Append("\\\"");
                else if (ch == '\\') sb.Append("\\\\");
                else if (ch < 0x20 || ch > 0x7E) sb.Append("\\u").Append(((int)ch).ToString("x4"));
                else sb.Append(ch);
            }
            return sb.Append('"').ToString();
        }

        // Canonical encoding of one stored value (used for both the model and the ESE dump).
        public static string Val(Col c, byte[] v)
        {
            switch (c.Type)
            {
                case K.Bit:
                case K.U8: return v[0].ToString(CultureInfo.InvariantCulture);
                case K.I16: return BitConverter.ToInt16(v, 0).ToString(CultureInfo.InvariantCulture);
                case K.U16: return BitConverter.ToUInt16(v, 0).ToString(CultureInfo.InvariantCulture);
                case K.I32: return BitConverter.ToInt32(v, 0).ToString(CultureInfo.InvariantCulture);
                case K.U32: return BitConverter.ToUInt32(v, 0).ToString(CultureInfo.InvariantCulture);
                case K.I64:
                case K.Cur: return BitConverter.ToInt64(v, 0).ToString(CultureInfo.InvariantCulture);
                case K.F32: return Str("f4:" + BitConverter.ToUInt32(v, 0).ToString("x8"));
                case K.F64: return Str("f8:" + BitConverter.ToUInt64(v, 0).ToString("x16"));
                case K.DT: return Str("dt:" + BitConverter.ToUInt64(v, 0).ToString("x16"));
                case K.Guid: return Str("guid:" + V.Hex(v));
                case K.Bin: return Str("hex:" + V.Hex(v));
                case K.Text: return Str(Decode(c, v));
                case K.LBin:
                    if (v.Length <= 256) return Str("hex:" + V.Hex(v));
                    return Str("lv:len=" + v.Length + ":sha256=" + V.Sha256(v));
                case K.LText:
                    if (v.Length <= 512) return Str(Decode(c, v));
                    return Str("lv:len=" + v.Length + ":sha256=" + V.Sha256(v));
            }
            return Str("hex:" + V.Hex(v));
        }

        static string Decode(Col c, byte[] v)
        {
            if (c.Cp == 1200) return Encoding.Unicode.GetString(v);
            StringBuilder sb = new StringBuilder();
            foreach (byte b in v) sb.Append((char)b);
            return sb.ToString();
        }

        public static string Cell(Col c, object o)
        {
            List<byte[]> l = o as List<byte[]>;
            if (l != null) return "[" + string.Join(",", l.Select(b => Val(c, b)).ToArray()) + "]";
            return Val(c, (byte[])o);
        }

        public static string Row(Tbl t, Dictionary<string, object> row)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"table\":").Append(Str(t.Name)).Append(",\"row\":{");
            bool first = true;
            foreach (Col c in t.Cols)
            {
                object o;
                if (!row.TryGetValue(c.Name, out o) || o == null) continue;
                if (!first) sb.Append(',');
                first = false;
                sb.Append(Str(c.Name)).Append(':').Append(Cell(c, o));
            }
            return sb.Append("}}").ToString();
        }
    }

    // ---------------------------------------------------------------- scenario configuration

    public class Cfg
    {
        public string Name;
        public string Desc;
        public string Base;
        public string Db;
        public int Page;
        public int LogKB;
        public int CacheMax;
        public int CkptDepth;
        public int Efv;
        public bool TwoPhase = true;
        public string End = "kill";     // kill | clean | quiesce-kill
        public ulong Seed;
        public string[] Covers = new string[0];
    }

    public class Scen
    {
        public Cfg C;
        public Func<List<Tbl>> Schema;
        public Action<Ctx> Setup;
        public Action<Ctx> Work;
    }

    // ---------------------------------------------------------------- execution context

    public class Ctx
    {
        public Cfg C;
        public string Dir;
        public string MetaDir;
        public string DbPath;
        public IntPtr Inst;
        public Model M = new Model();
        public Rng R;
        public List<Tbl> Schema;
        public Sess A;
        public Sess B;
        public SortedDictionary<string, int> Exec = new SortedDictionary<string, int>(StringComparer.Ordinal);
        public int TxCommitted, TxRolledBack, TxInnerCommitted, TxInnerRolledBack;
        public List<string> Phases = new List<string>();
        public List<string> Notes = new List<string>();
        public List<string> Uncommitted = new List<string>();
        public List<string> ExtraJson = new List<string>();

        public Tbl T(string name)
        {
            foreach (Tbl t in Schema) if (t.Name == name) return t;
            throw new Exception("no table " + name);
        }

        public static void Chk(int err, string what)
        {
            if (err < 0) throw new EseError(err, what);
        }

        static void Inc(IDictionary<string, int> d, string k)
        {
            int n;
            d.TryGetValue(k, out n);
            d[k] = n + 1;
        }

        void Count(Sess s, string op, Tbl t)
        {
            string k = op + ":" + t.Name;
            Inc(Exec, k);
            if (s.Tracked) Inc(M.Ops, k);
        }

        // ------------------------------------------------ instance / sessions

        public static void SetP(IntPtr inst, uint id, long val, string s)
        {
            IntPtr i = inst;
            Chk(N.JetSetSystemParameterW(ref i, IntPtr.Zero, id, new IntPtr(val), s), "JetSetSystemParameter(" + id + ")");
        }

        public void OpenInstance(string instName)
        {
            IntPtr inst;
            Chk(N.JetCreateInstance2W(out inst, instName, instName, 0), "JetCreateInstance2");
            string d = Dir.TrimEnd('\\') + "\\";
            string tmp = MetaDir.TrimEnd('\\') + "\\tmp\\";
            Directory.CreateDirectory(tmp);
            SetP(inst, 0, 0, d);            // JET_paramSystemPath
            SetP(inst, 2, 0, d);            // JET_paramLogFilePath
            SetP(inst, 1, 0, tmp);          // JET_paramTempPath
            SetP(inst, 3, 0, C.Base);       // JET_paramBaseName
            SetP(inst, 11, C.LogKB, null);  // JET_paramLogFileSize (KB)
            SetP(inst, 17, 0, null);        // JET_paramCircularLog
            SetP(inst, 34, 0, "On");        // JET_paramRecovery
            SetP(inst, 50, 1, null);        // JET_paramNoInformationEvent
            SetP(inst, 24, C.CkptDepth, null); // JET_paramCheckpointDepthMax (bytes)
            SetP(inst, 10, 0, null);        // JET_paramMaxTemporaryTables: no temp database
            if (C.Efv != 0) SetP(inst, 194, C.Efv, null); // JET_paramEngineFormatVersion
            Chk(N.JetInit(ref inst), "JetInit");
            Inst = inst;
        }

        public Sess OpenSession(string name, bool tracked, bool create)
        {
            Sess s = new Sess();
            s.Name = name;
            s.Tracked = tracked;
            Chk(N.JetBeginSessionW(Inst, out s.Id, null, null), "JetBeginSession");
            if (create)
            {
                Chk(N.JetCreateDatabase2W(s.Id, DbPath, 0, out s.Dbid, 0), "JetCreateDatabase2");
            }
            else
            {
                Chk(N.JetOpenDatabaseW(s.Id, DbPath, null, out s.Dbid, 0), "JetOpenDatabase");
            }
            return s;
        }

        public void CloseSession(Sess s)
        {
            foreach (var kv in s.Tabs) Chk(N.JetCloseTable(s.Id, kv.Value), "JetCloseTable");
            s.Tabs.Clear();
            Chk(N.JetCloseDatabase(s.Id, s.Dbid, 0), "JetCloseDatabase");
            Chk(N.JetEndSession(s.Id, 0), "JetEndSession");
        }

        public void CreateSchema(Sess s)
        {
            foreach (Tbl t in Schema)
            {
                IntPtr tid;
                Chk(N.JetCreateTableW(s.Id, s.Dbid, t.Name, 0, 0, out tid), "JetCreateTable " + t.Name);
                foreach (Col c in t.Cols)
                {
                    JET_COLUMNDEF def = new JET_COLUMNDEF();
                    def.cbStruct = (uint)Marshal.SizeOf(typeof(JET_COLUMNDEF));
                    def.coltyp = c.Type;
                    def.cp = c.Cp;
                    def.cbMax = c.CbMax;
                    def.grbit = c.Grbit;
                    Chk(N.JetAddColumnW(s.Id, tid, c.Name, ref def, c.Def, c.Def == null ? 0u : (uint)c.Def.Length, out c.Id),
                        "JetAddColumn " + t.Name + "." + c.Name);
                }
                foreach (Idx i in t.Idxs)
                {
                    string key = string.Join("\0", i.Key.Split(';')) + "\0\0";
                    Chk(N.JetCreateIndexW(s.Id, tid, i.Name, i.Grbit, key, (uint)(key.Length * 2), 100),
                        "JetCreateIndex " + t.Name + "." + i.Name);
                }
                Chk(N.JetCloseTable(s.Id, tid), "JetCloseTable");
            }
        }

        public void LoadColumnIds(Sess s)
        {
            foreach (Tbl t in Schema)
            {
                IntPtr tid = Tab(s, t);
                foreach (Col c in t.Cols)
                {
                    JET_COLUMNDEF def = new JET_COLUMNDEF();
                    uint cb = (uint)Marshal.SizeOf(typeof(JET_COLUMNDEF));
                    def.cbStruct = cb;
                    Chk(N.JetGetTableColumnInfoW(s.Id, tid, c.Name, ref def, cb, 0), "JetGetTableColumnInfo " + c.Name);
                    c.Id = def.columnid;
                }
            }
        }

        public IntPtr Tab(Sess s, Tbl t)
        {
            IntPtr tid;
            if (!s.Tabs.TryGetValue(t.Name, out tid))
            {
                Chk(N.JetOpenTableW(s.Id, s.Dbid, t.Name, IntPtr.Zero, 0, 0, out tid), "JetOpenTable " + t.Name);
                s.Tabs[t.Name] = tid;
            }
            return tid;
        }

        // ------------------------------------------------ transactions

        public void Begin(Sess s)
        {
            Chk(N.JetBeginTransaction(s.Id), "JetBeginTransaction");
            if (s.Tracked) s.Snaps.Push(M.Clone());
            s.Level++;
        }

        public void Commit(Sess s)
        {
            Chk(N.JetCommitTransaction(s.Id, 0), "JetCommitTransaction");
            if (s.Tracked) s.Snaps.Pop();
            s.Level--;
            if (s.Level == 0) TxCommitted++; else TxInnerCommitted++;
        }

        public void Rollback(Sess s)
        {
            Chk(N.JetRollback(s.Id, 0), "JetRollback");
            if (s.Tracked) M = s.Snaps.Pop();
            s.Level--;
            if (s.Level == 0) TxRolledBack++; else TxInnerRolledBack++;
        }

        // ------------------------------------------------ record operations

        void SetCol(Sess s, IntPtr tid, Col c, byte[] v, uint cb, uint grbit, uint ib, uint itag)
        {
            JET_SETINFO si = new JET_SETINFO();
            si.cbStruct = (uint)Marshal.SizeOf(typeof(JET_SETINFO));
            si.ibLongValue = ib;
            si.itagSequence = itag;
            Chk(N.JetSetColumn(s.Id, tid, c.Id, v, cb, grbit, ref si), "JetSetColumn " + c.Name);
        }

        static uint Len(byte[] v) { return v == null ? 0u : (uint)v.Length; }

        byte[] RetrieveCopy(Sess s, IntPtr tid, Col c)
        {
            byte[] buf = new byte[16];
            uint act;
            JET_RETINFO ri = new JET_RETINFO();
            ri.cbStruct = (uint)Marshal.SizeOf(typeof(JET_RETINFO));
            ri.itagSequence = 1;
            Chk(N.JetRetrieveColumn(s.Id, tid, c.Id, buf, (uint)buf.Length, out act, 1 /*JET_bitRetrieveCopy*/, ref ri), "JetRetrieveColumn copy");
            byte[] r = new byte[act];
            Array.Copy(buf, r, (int)act);
            return r;
        }

        public IntPtr Seek(Sess s, Tbl t, string key)
        {
            IntPtr tid = Tab(s, t);
            Chk(N.JetSetCurrentIndex2W(s.Id, tid, t.KeyIdx, 0), "JetSetCurrentIndex2 " + t.KeyIdx);
            byte[] k = V.FromHex(key);
            Chk(N.JetMakeKey(s.Id, tid, k, (uint)k.Length, 1 /*JET_bitNewKey*/), "JetMakeKey");
            Chk(N.JetSeek(s.Id, tid, 1 /*JET_bitSeekEQ*/), "JetSeek " + t.Name + " key " + key);
            return tid;
        }

        // kv: column name, value pairs; value is byte[], List<byte[]> (multi-valued), Op (Op.Sep) or null (skip).
        public string Insert(Sess s, Tbl t, params object[] kv)
        {
            IntPtr tid = Tab(s, t);
            Chk(N.JetPrepareUpdate(s.Id, tid, 0), "JetPrepareUpdate(insert) " + t.Name);
            Dictionary<string, object> row = new Dictionary<string, object>();
            foreach (Col c in t.Cols) if (c.Def != null) row[c.Name] = c.Def;
            for (int i = 0; i < kv.Length; i += 2)
            {
                Col c = t.C((string)kv[i]);
                object v = kv[i + 1];
                if (v == null) continue;
                List<byte[]> l = v as List<byte[]>;
                Op o = v as Op;
                if (l != null)
                {
                    foreach (byte[] b in l) SetCol(s, tid, c, b, Len(b), 0, 0, 0);
                    if (l.Count > 0) row[c.Name] = new List<byte[]>(l);
                }
                else if (o != null)
                {
                    SetCol(s, tid, c, o.V, Len(o.V), o.Grbit, 0, 1);
                    row[c.Name] = o.V;
                }
                else
                {
                    byte[] b = (byte[])v;
                    SetCol(s, tid, c, b, Len(b), b.Length == 0 ? K.SetZeroLength : 0, 0, 1);
                    row[c.Name] = b;
                }
            }
            if (t.AutoInc != null)
            {
                Col ac = t.C(t.AutoInc);
                row[ac.Name] = RetrieveCopy(s, tid, ac);
            }
            Chk(N.JetUpdate(s.Id, tid, IntPtr.Zero, 0, IntPtr.Zero), "JetUpdate(insert) " + t.Name);
            string key = V.Hex((byte[])row[t.KeyCol]);
            Count(s, "insert", t);
            if (s.Tracked)
            {
                var tab = M.Tab(t.Name);
                if (tab.ContainsKey(key)) throw new Exception("model already has key " + key + " in " + t.Name);
                tab[key] = row;
            }
            else
            {
                Journal(s, "insert", t, key, J.Row(t, row));
            }
            return key;
        }

        // kv: column name, Op pairs, applied in order inside one JetPrepareUpdate(replace).
        public void Update(Sess s, Tbl t, string key, params object[] kv)
        {
            IntPtr tid = Seek(s, t, key);
            Chk(N.JetPrepareUpdate(s.Id, tid, 2), "JetPrepareUpdate(replace) " + t.Name);
            Dictionary<string, object> row = s.Tracked ? new Dictionary<string, object>(M.Tab(t.Name)[key]) : null;
            List<string> desc = new List<string>();
            for (int i = 0; i < kv.Length; i += 2)
            {
                Col c = t.C((string)kv[i]);
                Op o = (Op)kv[i + 1];
                switch (o.Kind)
                {
                    case Op.Set:
                        if (o.V == null) SetCol(s, tid, c, null, 0, 0, 0, 1);
                        else SetCol(s, tid, c, o.V, Len(o.V), (o.V.Length == 0 ? K.SetZeroLength : 0) | o.Grbit, 0, 1);
                        break;
                    case Op.MvAppend: SetCol(s, tid, c, o.V, Len(o.V), 0, 0, 0); break;
                    case Op.MvReplace: SetCol(s, tid, c, o.V, Len(o.V), 0, 0, (uint)o.I); break;
                    case Op.MvRemove: SetCol(s, tid, c, null, 0, 0, 0, (uint)o.I); break;
                    case Op.LvAppend: SetCol(s, tid, c, o.V, Len(o.V), K.SetAppendLV, 0, 1); break;
                    case Op.LvOverwrite: SetCol(s, tid, c, o.V, Len(o.V), K.SetOverwriteLV, (uint)o.Off, 1); break;
                    case Op.LvSetSize: SetCol(s, tid, c, null, (uint)o.I, K.SetSizeLV, 0, 1); break;
                }
                if (row != null) ApplyToModel(row, c, o);
                desc.Add(Describe(c, o));
            }
            Chk(N.JetUpdate(s.Id, tid, IntPtr.Zero, 0, IntPtr.Zero), "JetUpdate(replace) " + t.Name);
            Count(s, "update", t);
            if (s.Tracked) M.Tab(t.Name)[key] = row;
            else Journal(s, "update", t, key, "[" + string.Join(",", desc.ToArray()) + "]");
        }

        static void ApplyToModel(Dictionary<string, object> row, Col c, Op o)
        {
            object cur;
            row.TryGetValue(c.Name, out cur);
            List<byte[]> l = cur as List<byte[]>;
            byte[] b = cur as byte[];
            switch (o.Kind)
            {
                case Op.Set:
                    if (c.MV)
                    {
                        // itagSequence 1: replaces (or with NULL removes) the first value only
                        l = l == null ? new List<byte[]>() : new List<byte[]>(l);
                        if (o.V == null) { if (l.Count > 0) l.RemoveAt(0); }
                        else if (l.Count == 0) l.Add(o.V);
                        else l[0] = o.V;
                        if (l.Count == 0) row.Remove(c.Name); else row[c.Name] = l;
                    }
                    else if (o.V == null) row.Remove(c.Name);
                    else row[c.Name] = o.V;
                    break;
                case Op.MvAppend:
                    l = l == null ? new List<byte[]>() : new List<byte[]>(l);
                    l.Add(o.V);
                    row[c.Name] = l;
                    break;
                case Op.MvReplace:
                    l = new List<byte[]>(l);
                    l[o.I - 1] = o.V;
                    row[c.Name] = l;
                    break;
                case Op.MvRemove:
                    l = new List<byte[]>(l);
                    l.RemoveAt(o.I - 1);
                    if (l.Count == 0) row.Remove(c.Name); else row[c.Name] = l;
                    break;
                case Op.LvAppend:
                    if (b == null) row[c.Name] = o.V;
                    else
                    {
                        byte[] n = new byte[b.Length + o.V.Length];
                        Array.Copy(b, n, b.Length);
                        Array.Copy(o.V, 0, n, b.Length, o.V.Length);
                        row[c.Name] = n;
                    }
                    break;
                case Op.LvOverwrite:
                    {
                        byte[] n = new byte[Math.Max(b.Length, o.Off + o.V.Length)];
                        Array.Copy(b, n, b.Length);
                        Array.Copy(o.V, 0, n, o.Off, o.V.Length);
                        row[c.Name] = n;
                    }
                    break;
                case Op.LvSetSize:
                    {
                        byte[] n = new byte[o.I];
                        if (b != null) Array.Copy(b, n, Math.Min(b.Length, o.I));
                        row[c.Name] = n;
                    }
                    break;
            }
        }

        static string Describe(Col c, Op o)
        {
            string v = o.V == null ? "null" : J.Val(c, o.V);
            switch (o.Kind)
            {
                case Op.Set: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"" + (o.Grbit == K.SetSeparateLV ? "set-separate" : "set") + "\",\"value\":" + v + "}";
                case Op.MvAppend: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"mv-append\",\"value\":" + v + "}";
                case Op.MvReplace: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"mv-replace\",\"itag\":" + o.I + ",\"value\":" + v + "}";
                case Op.MvRemove: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"mv-remove\",\"itag\":" + o.I + "}";
                case Op.LvAppend: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"lv-append\",\"value\":" + v + "}";
                case Op.LvOverwrite: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"lv-overwrite\",\"offset\":" + o.Off + ",\"value\":" + v + "}";
                case Op.LvSetSize: return "{\"column\":" + J.Str(c.Name) + ",\"op\":\"lv-set-size\",\"size\":" + o.I + "}";
            }
            return "{}";
        }

        public void Delete(Sess s, Tbl t, string key)
        {
            IntPtr tid = Seek(s, t, key);
            Chk(N.JetDelete(s.Id, tid), "JetDelete " + t.Name);
            Count(s, "delete", t);
            if (s.Tracked)
            {
                if (!M.Tab(t.Name).Remove(key)) throw new Exception("model has no key " + key);
            }
            else Journal(s, "delete", t, key, null);
        }

        public void Escrow(Sess s, Tbl t, string key, string col, long delta)
        {
            IntPtr tid = Seek(s, t, key);
            Col c = t.C(col);
            byte[] d = c.Type == K.I64 ? V.I64(delta) : V.I32((int)delta);
            Chk(N.JetEscrowUpdate(s.Id, tid, c.Id, d, (uint)d.Length, IntPtr.Zero, 0, IntPtr.Zero, 0), "JetEscrowUpdate " + col);
            Count(s, "escrow", t);
            if (s.Tracked)
            {
                var row = new Dictionary<string, object>(M.Tab(t.Name)[key]);
                byte[] cur = (byte[])row[c.Name];
                row[c.Name] = c.Type == K.I64 ? V.I64(V.ToI64(cur) + delta) : V.I32(V.ToI32(cur) + (int)delta);
                M.Tab(t.Name)[key] = row;
            }
            else
            {
                Journal(s, "escrow", t, key, "{\"column\":" + J.Str(col) + ",\"delta\":" + delta + "}");
            }
        }

        void Journal(Sess s, string op, Tbl t, string key, string detail)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"session\":").Append(J.Str(s.Name)).Append(",\"op\":\"").Append(op).Append("\",\"table\":")
              .Append(J.Str(t.Name)).Append(",\"key\":").Append(J.Val(t.C(t.KeyCol), V.FromHex(key)));
            if (detail != null) sb.Append(",\"detail\":").Append(detail);
            sb.Append('}');
            Uncommitted.Add(sb.ToString());
        }

        // ------------------------------------------------ model helpers

        public List<string> Keys(Tbl t)
        {
            List<string> k = M.Tab(t.Name).Keys.ToList();
            k.Sort(StringComparer.Ordinal);
            return k;
        }

        public List<int> Ids(Tbl t)
        {
            List<int> ids = M.Tab(t.Name).Keys.Select(k => V.ToI32(V.FromHex(k))).ToList();
            ids.Sort();
            return ids;
        }

        public int PickId(Tbl t, Func<int, bool> ok)
        {
            List<int> ids = Ids(t).Where(ok).ToList();
            if (ids.Count == 0) throw new Exception("no candidate rows in " + t.Name);
            return ids[R.Int(ids.Count)];
        }

        public static string KeyI32(int id) { return V.Hex(V.I32(id)); }
        public static string KeyI64(long id) { return V.Hex(V.I64(id)); }

        public Dictionary<string, object> Row(Tbl t, string key) { return M.Tab(t.Name)[key]; }

        public bool Has(Tbl t, string key) { return M.Tab(t.Name).ContainsKey(key); }

        public byte[] Get(Tbl t, string key, string col)
        {
            object o;
            M.Tab(t.Name)[key].TryGetValue(col, out o);
            return o as byte[];
        }

        public List<byte[]> GetMv(Tbl t, string key, string col)
        {
            object o;
            M.Tab(t.Name)[key].TryGetValue(col, out o);
            List<byte[]> l = o as List<byte[]>;
            return l ?? new List<byte[]>();
        }

        public string LogFiles()
        {
            var names = Directory.GetFiles(Dir, C.Base + "*.log").Select(p => Path.GetFileName(p)).ToList();
            names.Sort(StringComparer.OrdinalIgnoreCase);
            return string.Join(" ", names.ToArray());
        }

        public int LogGenerationsOnDisk()
        {
            // <base>.log is the current generation; archived ones are <base>XXXXX.log (hex).
            return Directory.GetFiles(Dir, C.Base + "*.log")
                .Select(p => Path.GetFileNameWithoutExtension(p))
                .Count(n => n.Length > C.Base.Length && !n.EndsWith("tmp", StringComparison.OrdinalIgnoreCase)) + 1;
        }

        // ------------------------------------------------ dump of the model, in the canonical format

        public List<string> ModelDump()
        {
            List<string> lines = new List<string>();
            foreach (Tbl t in Schema)
            {
                var tab = M.Tab(t.Name);
                foreach (string k in Keys(t)) lines.Add(J.Row(t, tab[k]));
            }
            return lines;
        }
    }

    // ---------------------------------------------------------------- scenarios

    static class Scenarios
    {
        static Scen Make(string name, string db, string baseName, int page, int logKB, int cache, int ckpt, ulong seed,
                         bool twoPhase, string desc, string[] covers)
        {
            Scen s = new Scen();
            Cfg c = new Cfg();
            c.Name = name; c.Db = db; c.Base = baseName; c.Page = page; c.LogKB = logKB; c.CacheMax = cache;
            c.CkptDepth = ckpt; c.Seed = seed; c.TwoPhase = twoPhase; c.Desc = desc; c.Covers = covers;
            s.C = c;
            s.Setup = x => { };
            return s;
        }

        public static List<Scen> All()
        {
            List<Scen> l = new List<Scen>();
            Scen s;

            s = Make("01-inserts-4k", "test.edb", "edb", 4096, 128, 64, 128 * 1024, 101, false,
                "Database, table and 1200 inserts in one run: ids 1-400 ascending (append splits), then 800 more in random order, 20 rows per committed transaction.",
                new[] { "inserts only", "several log generations, checkpoint past generation 1" });
            s.Schema = ItemsSchema;
            s.Work = x => InsertsWork(x, 400, 800, 20);
            l.Add(s);

            s = Make("02-splits-3level-4k", "WebCacheV01.dat", "V01", 4096, 256, 64, 256 * 1024, 202, false,
                "256 records of about 1.8 KB with 184-byte binary keys in 32 long-prefix groups, inserted in random order (8 per transaction), so leaf and internal pages split and the primary tree grows to 3 levels; plus a non-unique secondary index.",
                new[] { "page splits", "multi-level (3-level) tree", "secondary index inserts" });
            s.Schema = SplitsSchema;
            s.Work = SplitsWork;
            l.Add(s);

            s = Make("03-updates-8k", "Windows.edb", "MSS", 8192, 128, 48, 128 * 1024, 303, true,
                "400 rows created and cleanly shut down, then about 300 updates of fixed, variable, tagged and multi-valued tagged columns (set, NULL, grow, shrink, MV append/replace/remove/clear), 1-4 per transaction, a few transactions rolled back.",
                new[] { "fixed column updates", "variable column updates", "tagged multi-valued add/replace/remove", "re-attach after clean shutdown" });
            s.Schema = UpdatesSchema;
            s.Setup = UpdatesSetup;
            s.Work = UpdatesWork;
            l.Add(s);

            s = Make("04-deletes-merges-4k", "events.edb", "edb", 4096, 128, 64, 128 * 1024, 404, true,
                "2000+200 rows set up, then range deletes (ids 201-1200) emptying pages, every third row deleted in 1301-1900 (partial merges), a whole table emptied, delete+reinsert of the same key in one transaction, and inserts into the emptied key range and at the end.",
                new[] { "deletes", "page merges / empty pages", "inserts into freed space", "secondary index deletes" });
            s.Schema = DeletesSchema;
            s.Setup = DeletesSetup;
            s.Work = DeletesWork;
            l.Add(s);

            s = Make("05-long-values-4k", "blobs.dat", "V01", 4096, 128, 64, 128 * 1024, 505, true,
                "LongBinary/LongText values of 2-40 KB (long-value tree): inserted, replaced larger and smaller, appended, overwritten in the middle, truncated and extended with JET_bitSetSizeLV, set to NULL, forced separate, and rows with long values deleted; one transaction rolled back.",
                new[] { "long values insert/grow/shrink/overwrite/append/delete", "separated small long values" });
            s.Schema = LvSchema;
            s.Setup = LvSetup;
            s.Work = LvWork;
            l.Add(s);

            s = Make("06-secondary-indexes-8k", "people.edb", "edb", 8192, 128, 48, 128 * 1024, 606, true,
                "Three tables with unique, non-unique, descending, multi-column and multi-valued secondary indexes (one table has no primary index), with inserts, deletes and updates of indexed columns.",
                new[] { "secondary index updates", "unique and non-unique indexes", "multi-valued index", "table without primary index" });
            s.Schema = IndexesSchema;
            s.Setup = IndexesSetup;
            s.Work = IndexesWork;
            l.Add(s);

            s = Make("07-uncommitted-escrow-4k", "accounts.edb", "MSS", 4096, 128, 64, 128 * 1024, 707, true,
                "Escrow (JetEscrowUpdate) on Long and LongLong columns with defaults, explicit JetRollback transactions, nested transactions (inner rolled back / outer committed, inner committed / outer rolled back, three levels), and session B's transaction left open at the crash with inserts, updates, deletes, long-value and escrow changes interleaved with session A's commits.",
                new[] { "escrow updates", "uncommitted transaction at crash", "explicit rollback", "nested transactions" });
            s.Schema = AccountsSchema;
            s.Setup = AccountsSetup;
            s.Work = AccountsWork;
            l.Add(s);

            s = Make("08-big-transaction-4k", "bulk.edb", "edb", 4096, 64, 64, 64 * 1024, 808, true,
                "Small committed transactions, then one committed transaction of 500 inserts and 80 updates (about 300 KB of log records) that spans several 64 KB log files, then more small transactions.",
                new[] { "transaction spanning log file boundaries", "many log generations" });
            s.Schema = BulkSchema;
            s.Setup = BulkSetup;
            s.Work = BulkWork;
            l.Add(s);

            foreach (int pg in new[] { 4096, 8192, 32768 })
            {
                int cache = pg == 4096 ? 96 : (pg == 8192 ? 48 : 24);
                s = Make("09-mixed-" + (pg / 1024) + "k", "mixed.edb", "edb", pg, 128, cache, 128 * 1024, 909, true,
                    "The same mixed workload at every page size: inserts, updates (fixed, variable, multi-valued), long-value changes, deletes, escrow, autoincrement child rows, rollbacks, nested transactions, one larger transaction, and an uncommitted transaction at the crash.",
                    new[] { "same workload at 4/8/32 KB pages", "mixed operations", "uncommitted transaction at crash" });
                s.Schema = MixedSchema;
                s.Setup = x => MixedSetup(x, 300);
                s.Work = x => MixedWork(x, 150, true);
                l.Add(s);
            }

            s = Make("10-srum-like-4k", "SRUDB.dat", "SRU", 4096, 64, 64, 64 * 1024, 1010, true,
                "SRUM-like tables (id map with IdType/IdIndex/IdBlob, two provider tables with AutoIncId, TimeStamp, AppId, UserId and LongLong counters, a checkpoint row) written in hourly batches, with new id-map entries, a checkpoint row update per batch and pruning deletes.",
                new[] { "SRUM-like schema", "autoincrement", "periodic batches", "many 64 KB log generations" });
            s.Schema = SrumSchema;
            s.Setup = SrumSetup;
            s.Work = SrumWork;
            l.Add(s);

            s = Make("11-ntds-like-8k", "ntds.dit", "edb", 8192, 128, 48, 128 * 1024, 1111, true,
                "NTDS-like wide table with 7 fixed and 48 tagged columns (sparse; text, integer, binary, long-binary and multi-valued), sparse attribute changes, inserts and deletes.",
                new[] { "wide table with many tagged columns", "sparse tagged updates" });
            s.Schema = NtdsSchema;
            s.Setup = NtdsSetup;
            s.Work = NtdsWork;
            l.Add(s);

            foreach (int efv in new[] { 8920, 9060, 9200 })
            {
                s = Make("12-efv-" + efv + "-4k", "efv.edb", "edb", 4096, 128, 64, 128 * 1024, 1212, true,
                    "A smaller mixed workload with JET_paramEngineFormatVersion = " + efv + ", so the logs and database use an older format.",
                    new[] { "older engine format version / log format" });
                s.C.Efv = efv;
                s.Schema = MixedSchema;
                s.Setup = x => MixedSetup(x, 150);
                s.Work = x => MixedWork(x, 60, false);
                l.Add(s);
            }

            s = Make("13-clean-shutdown-4k", "clean.edb", "edb", 4096, 128, 64, 128 * 1024, 1313, false,
                "Inserts, updates and deletes, then a normal JetTerm: the database is in Clean Shutdown state and the logs need no replay.",
                new[] { "clean database, nothing to replay" });
            s.C.End = "clean";
            s.Schema = ItemsSchema;
            s.Work = SmallItemsWork;
            l.Add(s);

            s = Make("14-dirty-all-flushed-4k", "flushed.edb", "edb", 4096, 128, 64, 128 * 1024, 1414, false,
                "Inserts, updates and deletes, then JetStopServiceInstance2(JET_bitStopServiceQuiesceCaches) flushes every dirty page before the process is killed: dirty, but every committed change is already in the database file. The checkpoint file still trails (ESE rewrites it only on a log roll or in its periodic checkpoint task), so recovery reads from there and finds every page already newer than the log records.",
                new[] { "dirty database whose committed changes are all flushed" });
            s.C.End = "quiesce-kill";
            s.Schema = ItemsSchema;
            s.Work = SmallItemsWork;
            l.Add(s);

            s = Make("15-fresh-create-4k", "fresh.edb", "edb", 4096, 128, 4096, 20 * 1024 * 1024, 1515, false,
                "Database created, two tables, inserts, updates and deletes with a large cache and the default checkpoint depth, then killed: the checkpoint is still in generation 1, so recovery replays everything from the database creation.",
                new[] { "replay from database creation (checkpoint at generation 1)" });
            s.Schema = FreshSchema;
            s.Work = FreshWork;
            l.Add(s);

            return l;
        }

        // ============================================================ 01 / 13 / 14: Items

        static List<Tbl> ItemsSchema()
        {
            return new List<Tbl> {
                new Tbl("Items")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Name", K.Text, 0, 200, 1200)
                    .Add("Qty", K.I32, K.Fixed)
                    .Add("Price", K.F64, K.Fixed)
                    .Add("Created", K.DT, K.Fixed)
                    .Add("Flags", K.U8, K.Fixed)
                    .Add("Comment", K.Text, 0, 255, 1252)
                    .Index("PK_Items", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Keyed("Id", "PK_Items")
            };
        }

        static void InsertItem(Ctx x, Sess s, int id)
        {
            Rng r = x.R;
            x.Insert(s, x.T("Items"),
                "Id", V.I32(id),
                "Name", V.TU(V.Words(r, 60, true)),
                "Qty", V.I32(r.Int(1000)),
                "Price", V.F64(r.Int(100000) / 100.0),
                "Created", V.DT(id * 60L + r.Int(60)),
                "Flags", V.U8(r.Int(256)),
                "Comment", r.Pct(70) ? V.TA(V.Words(r, 120, false)) : null);
        }

        static void InsertsWork(Ctx x, int ascending, int random, int perTx)
        {
            List<int> ids = Enumerable.Range(1, ascending).ToList();
            List<int> rest = Enumerable.Range(ascending + 1, random).ToList();
            x.R.Shuffle(rest);
            ids.AddRange(rest);
            for (int i = 0; i < ids.Count; i += perTx)
            {
                x.Begin(x.A);
                for (int j = i; j < Math.Min(ids.Count, i + perTx); j++) InsertItem(x, x.A, ids[j]);
                x.Commit(x.A);
            }
            x.Phases.Add("work: insert Items ids 1-" + ascending + " ascending, then " + random + " more ids in random order, " + perTx + " rows per committed transaction; then TerminateProcess");
        }

        static void SmallItemsWork(Ctx x)
        {
            Tbl t = x.T("Items");
            List<int> ids = Enumerable.Range(1, 600).ToList();
            x.R.Shuffle(ids);
            for (int i = 0; i < ids.Count; i += 20)
            {
                x.Begin(x.A);
                for (int j = i; j < i + 20; j++) InsertItem(x, x.A, ids[j]);
                x.Commit(x.A);
            }
            for (int i = 0; i < 20; i++)
            {
                x.Begin(x.A);
                for (int j = 0; j < 5; j++)
                {
                    int id = x.PickId(t, v => true);
                    x.Update(x.A, t, Ctx.KeyI32(id), "Qty", Op.S(V.I32(x.R.Int(5000))), "Name", Op.S(V.TU(V.Words(x.R, 90, true))));
                }
                x.Commit(x.A);
            }
            for (int i = 0; i < 5; i++)
            {
                x.Begin(x.A);
                for (int j = 0; j < 20; j++) x.Delete(x.A, t, Ctx.KeyI32(x.PickId(t, v => true)));
                x.Commit(x.A);
            }
            x.Phases.Add("work: 600 inserts (20 per transaction), 20 transactions of 5 updates, 5 transactions of 20 deletes");
        }

        // ============================================================ 02: splits

        static List<Tbl> SplitsSchema()
        {
            return new List<Tbl> {
                new Tbl("Container")
                    .Add("Key", K.Bin, K.NotNull, 255)
                    .Add("Seq", K.I32, K.Fixed)
                    .Add("P1", K.Bin, 0, 255)
                    .Add("P2", K.Bin, 0, 255)
                    .Add("P3", K.Bin, 0, 255)
                    .Add("T1", K.Text, 0, 255, 1252)
                    .Add("Url", K.Text, 0, 254, 1200)
                    .Add("Blob", K.LBin, K.Tagged)
                    .Index("PK_Container", "+Key", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxSeq", "+Seq", 0)
                    .Keyed("Key", "PK_Container")
            };
        }

        static void SplitsWork(Ctx x)
        {
            Rng r = x.R;
            Tbl t = x.T("Container");
            const int groups = 32, perGroup = 8, prefix = 180;
            List<byte[]> prefixes = new List<byte[]>();
            for (int g = 0; g < groups; g++) prefixes.Add(r.Bytes(prefix));
            List<int> order = Enumerable.Range(0, groups * perGroup).ToList();
            r.Shuffle(order);
            int n = 0;
            for (int i = 0; i < order.Count; i += 8)
            {
                x.Begin(x.A);
                for (int j = i; j < Math.Min(order.Count, i + 8); j++)
                {
                    int g = order[j] / perGroup, k = order[j] % perGroup;
                    byte[] key = new byte[prefix + 4];
                    Array.Copy(prefixes[g], key, prefix);
                    key[prefix] = 0; key[prefix + 1] = 0; key[prefix + 2] = (byte)(k >> 8); key[prefix + 3] = (byte)k;
                    n++;
                    x.Insert(x.A, t,
                        "Key", key,
                        "Seq", V.I32(r.Int(50)),
                        "P1", V.Payload(r, 255, n),
                        "P2", V.Payload(r, 255, n + 1),
                        "P3", V.Payload(r, 255, n + 2),
                        "T1", V.TA(V.Words(r, 250, false)),
                        "Url", V.TU("https://example.test/" + V.Words(r, 100, true).Replace(' ', '/')),
                        "Blob", V.Lv(n, 0, 400));
                }
                x.Commit(x.A);
            }
            x.Phases.Add("work: create table, insert " + order.Count + " records (" + groups + " key groups x " + perGroup + ") in random order, 8 per committed transaction; then TerminateProcess");
        }

        // ============================================================ 03: updates

        static readonly string[] FixedCols = { "FLong", "FLL", "FDT", "FBit", "FU8", "FI16", "FU16", "FU32", "FGuid", "FDbl", "FCur" };
        static readonly string[] MvCols = { "MvLong", "MvText", "MvBin", "MvGuid" };

        static List<Tbl> UpdatesSchema()
        {
            return new List<Tbl> {
                new Tbl("Docs")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("FLong", K.I32, K.Fixed)
                    .Add("FLL", K.I64, K.Fixed)
                    .Add("FDT", K.DT, K.Fixed)
                    .Add("FBit", K.Bit, K.Fixed)
                    .Add("FU8", K.U8, K.Fixed)
                    .Add("FI16", K.I16, K.Fixed)
                    .Add("FU16", K.U16, K.Fixed)
                    .Add("FU32", K.U32, K.Fixed)
                    .Add("FGuid", K.Guid, K.Fixed)
                    .Add("FDbl", K.F64, K.Fixed)
                    .Add("FCur", K.Cur, K.Fixed)
                    .Add("VText", K.Text, 0, 200, 1200)
                    .Add("VBin", K.Bin, 0, 255)
                    .Add("VAscii", K.Text, 0, 255, 1252)
                    .Add("TText", K.LText, K.Tagged, 0, 1200)
                    .Add("TBin", K.LBin, K.Tagged)
                    .Add("MvLong", K.I32, K.Tagged | K.MV)
                    .Add("MvText", K.Text, K.Tagged | K.MV, 120, 1200)
                    .Add("MvBin", K.Bin, K.Tagged | K.MV, 255)
                    .Add("MvGuid", K.Guid, K.Tagged | K.MV)
                    .Index("PK_Docs", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxFLong", "+FLong", 0)
                    .Keyed("Id", "PK_Docs")
            };
        }

        static byte[] FixedValue(Rng r, string col)
        {
            switch (col)
            {
                case "FLong": return V.I32(r.Range(-100000, 100000));
                case "FLL": return V.I64(((long)r.Next()) >> 8);
                case "FDT": return V.DT(r.Int(86400 * 365));
                case "FBit": return V.Bit(r.Pct(50));
                case "FU8": return V.U8(r.Int(256));
                case "FI16": return V.I16((short)r.Range(-30000, 30000));
                case "FU16": return V.U16((ushort)r.Int(65536));
                case "FU32": return V.U32((uint)r.Next());
                case "FGuid": return r.Bytes(16);
                case "FDbl": return V.F64(r.Range(-1000000, 1000000) / 7.0);
                case "FCur": return V.I64(r.Range(-1000000, 1000000) * 100L);
            }
            throw new Exception(col);
        }

        static byte[] MvValue(Rng r, string col, int salt)
        {
            switch (col)
            {
                case "MvLong": return V.I32(salt * 1000 + r.Int(1000));
                case "MvText": return V.TU(V.Words(r, 50, true) + " #" + salt);
                case "MvBin": return V.Payload(r, r.Range(4, 60), salt);
                case "MvGuid": return r.Bytes(16);
            }
            throw new Exception(col);
        }

        static void UpdatesSetup(Ctx x)
        {
            Rng r = x.R;
            Tbl t = x.T("Docs");
            for (int id = 1; id <= 400; id++)
            {
                if ((id - 1) % 200 == 0) x.Begin(x.A);
                List<object> kv = new List<object> { "Id", V.I32(id) };
                foreach (string c in FixedCols) if (r.Pct(90)) { kv.Add(c); kv.Add(FixedValue(r, c)); }
                if (r.Pct(90)) { kv.Add("VText"); kv.Add(V.TU(V.Words(r, 90, true))); }
                if (r.Pct(80)) { kv.Add("VBin"); kv.Add(V.Payload(r, r.Range(1, 255), id)); }
                if (r.Pct(80)) { kv.Add("VAscii"); kv.Add(V.TA(V.Words(r, 200, false))); }
                if (r.Pct(50)) { kv.Add("TText"); kv.Add(V.TU(V.Words(r, 300, true))); }
                if (r.Pct(50)) { kv.Add("TBin"); kv.Add(V.Payload(r, r.Range(10, 200), id)); }
                foreach (string c in MvCols)
                {
                    int cnt = r.Int(5);
                    if (cnt == 0) continue;
                    List<byte[]> vals = new List<byte[]>();
                    for (int i = 0; i < cnt; i++) vals.Add(MvValue(r, c, id * 10 + i));
                    kv.Add(c); kv.Add(vals);
                }
                x.Insert(x.A, t, kv.ToArray());
                if (id % 200 == 0) x.Commit(x.A);
            }
            x.Phases.Add("setup: create database and table Docs, insert 400 rows (200 per transaction), clean JetTerm");
        }

        static void UpdatesWork(Ctx x)
        {
            Rng r = x.R;
            Tbl t = x.T("Docs");
            int salt = 100000;
            for (int tx = 0; tx < 120; tx++)
            {
                x.Begin(x.A);
                int nUpd = 1 + r.Int(4);
                for (int u = 0; u < nUpd; u++)
                {
                    int id = x.PickId(t, v => true);
                    string key = Ctx.KeyI32(id);
                    List<object> ops = new List<object>();
                    foreach (string c in FixedCols)
                    {
                        int p = r.Int(100);
                        if (p < 22) { ops.Add(c); ops.Add(Op.S(FixedValue(r, c))); }
                        else if (p < 27) { ops.Add(c); ops.Add(Op.Null()); }
                    }
                    int q = r.Int(100);
                    if (q < 20) { ops.Add("VText"); ops.Add(Op.S(V.TU(V.Words(r, r.Pct(50) ? 20 : 99, true)))); }
                    else if (q < 25) { ops.Add("VText"); ops.Add(Op.Null()); }
                    q = r.Int(100);
                    if (q < 20) { ops.Add("VBin"); ops.Add(Op.S(V.Payload(r, r.Range(1, 255), salt++))); }
                    else if (q < 25) { ops.Add("VBin"); ops.Add(Op.Null()); }
                    q = r.Int(100);
                    if (q < 15) { ops.Add("VAscii"); ops.Add(Op.S(V.TA(V.Words(r, r.Range(5, 250), false)))); }
                    else if (q < 20) { ops.Add("VAscii"); ops.Add(Op.Null()); }
                    q = r.Int(100);
                    if (q < 15) { ops.Add("TText"); ops.Add(Op.S(V.TU(V.Words(r, r.Range(5, 400), true)))); }
                    else if (q < 20) { ops.Add("TText"); ops.Add(Op.Null()); }
                    q = r.Int(100);
                    if (q < 15) { ops.Add("TBin"); ops.Add(Op.S(V.Payload(r, r.Range(10, 300), salt++))); }
                    else if (q < 20) { ops.Add("TBin"); ops.Add(Op.Null()); }
                    foreach (string c in MvCols)
                    {
                        if (!r.Pct(45)) continue;
                        int cnt = x.GetMv(t, key, c).Count;
                        int kind = r.Int(10);
                        if (cnt == 0 || kind < 4)
                        {
                            int add = 1 + r.Int(2);
                            for (int a = 0; a < add; a++) { ops.Add(c); ops.Add(Op.MvAdd(MvValue(r, c, salt++))); cnt++; }
                        }
                        else if (kind < 7)
                        {
                            ops.Add(c); ops.Add(Op.MvSet(1 + r.Int(cnt), MvValue(r, c, salt++)));
                        }
                        else if (kind < 9)
                        {
                            ops.Add(c); ops.Add(Op.MvDel(1 + r.Int(cnt))); cnt--;
                        }
                        else
                        {
                            while (cnt > 0) { ops.Add(c); ops.Add(Op.MvDel(1)); cnt--; }
                        }
                    }
                    if (ops.Count == 0) { ops.Add("FLong"); ops.Add(Op.S(FixedValue(r, "FLong"))); }
                    x.Update(x.A, t, key, ops.ToArray());
                }
                if (tx % 30 == 29) x.Rollback(x.A); else x.Commit(x.A);
            }
            x.Phases.Add("work: 120 transactions of 1-4 row updates (every 30th rolled back); then TerminateProcess");
        }

        // ============================================================ 04: deletes

        static List<Tbl> DeletesSchema()
        {
            return new List<Tbl> {
                new Tbl("Events")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Kind", K.I32, K.Fixed)
                    .Add("At", K.DT, K.Fixed)
                    .Add("Data", K.Bin, 0, 255)
                    .Add("Note", K.Text, 0, 120, 1252)
                    .Index("PK_Events", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxKind", "+Kind", 0)
                    .Keyed("Id", "PK_Events"),
                new Tbl("Scratch")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Val", K.Bin, 0, 120)
                    .Index("PK_Scratch", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Keyed("Id", "PK_Scratch")
            };
        }

        static void InsertEvent(Ctx x, int id)
        {
            Rng r = x.R;
            x.Insert(x.A, x.T("Events"),
                "Id", V.I32(id),
                "Kind", V.I32(r.Int(20)),
                "At", V.DT(id * 17L),
                "Data", V.Payload(r, r.Range(40, 90), id),
                "Note", r.Pct(80) ? V.TA(V.Words(r, 60, false)) : null);
        }

        static void DeletesSetup(Ctx x)
        {
            for (int id = 1; id <= 2000; id++)
            {
                if ((id - 1) % 500 == 0) x.Begin(x.A);
                InsertEvent(x, id);
                if (id % 500 == 0) x.Commit(x.A);
            }
            Tbl s = x.T("Scratch");
            x.Begin(x.A);
            for (int id = 1; id <= 200; id++) x.Insert(x.A, s, "Id", V.I32(id), "Val", V.Payload(x.R, 100, id));
            x.Commit(x.A);
            x.Phases.Add("setup: create database, insert Events 1-2000 (500 per transaction) and Scratch 1-200, clean JetTerm");
        }

        static void DeletesWork(Ctx x)
        {
            Tbl ev = x.T("Events");
            Tbl sc = x.T("Scratch");
            int chunk = 0, appendId = 100000, refill = 0;
            for (int start = 201; start <= 1200; start += 50)
            {
                x.Begin(x.A);
                for (int id = start; id < start + 50 && id <= 1200; id++) x.Delete(x.A, ev, Ctx.KeyI32(id));
                x.Commit(x.A);
                if (++chunk % 2 == 0)
                {
                    x.Begin(x.A);
                    InsertEvent(x, appendId++);
                    InsertEvent(x, appendId++);
                    for (int k = 0; k < 3; k++)
                    {
                        int id = 203 + 37 * refill++;
                        if (id < start && !x.Has(ev, Ctx.KeyI32(id))) InsertEvent(x, id);
                    }
                    x.Commit(x.A);
                }
            }
            // a delete chunk that is rolled back
            x.Begin(x.A);
            for (int id = 1250; id < 1300; id++) x.Delete(x.A, ev, Ctx.KeyI32(id));
            x.Rollback(x.A);
            // every third row of 1301-1900
            List<int> third = Enumerable.Range(1301, 600).Where(i => i % 3 == 0).ToList();
            for (int i = 0; i < third.Count; i += 50)
            {
                x.Begin(x.A);
                for (int j = i; j < Math.Min(third.Count, i + 50); j++) x.Delete(x.A, ev, Ctx.KeyI32(third[j]));
                x.Commit(x.A);
            }
            // empty the Scratch table
            for (int start = 1; start <= 200; start += 50)
            {
                x.Begin(x.A);
                for (int id = start; id < start + 50; id++) x.Delete(x.A, sc, Ctx.KeyI32(id));
                x.Commit(x.A);
            }
            // delete + reinsert of the same key inside one transaction
            for (int i = 0; i < 6; i++)
            {
                int id = x.PickId(ev, v => v > 1900 && v <= 2000);
                x.Begin(x.A);
                x.Delete(x.A, ev, Ctx.KeyI32(id));
                InsertEvent(x, id);
                x.Commit(x.A);
            }
            // a few updates of surviving rows
            for (int i = 0; i < 20; i++)
            {
                int id = x.PickId(ev, v => true);
                if (i % 5 == 0) x.Begin(x.A);
                x.Update(x.A, ev, Ctx.KeyI32(id), "Data", Op.S(V.Payload(x.R, x.R.Range(10, 255), id + 7)), "Kind", Op.S(V.I32(x.R.Int(20))));
                if (i % 5 == 4) x.Commit(x.A);
            }
            x.Phases.Add("work: delete Events 201-1200 (50 per transaction) with inserts at the end and into the freed range after every second chunk; one rolled-back delete chunk (1250-1299); delete every third id in 1301-1900; delete all 200 Scratch rows; 6 delete+reinsert transactions; 20 updates in 4 transactions; then TerminateProcess");
        }

        // ============================================================ 05: long values

        static List<Tbl> LvSchema()
        {
            return new List<Tbl> {
                new Tbl("Blobs")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Name", K.Text, 0, 200, 1200)
                    .Add("Rev", K.I32, K.Fixed)
                    .Add("Data", K.LBin, K.Tagged)
                    .Add("Body", K.LText, K.Tagged, 0, 1200)
                    .Add("Small", K.LBin, K.Tagged)
                    .Index("PK_Blobs", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Keyed("Id", "PK_Blobs")
            };
        }

        static int lvVer = 1;

        static void InsertBlob(Ctx x, Sess s, int id, int dataLen, int bodyChars)
        {
            Rng r = x.R;
            int smallLen = r.Range(50, 200);
            object small = id <= 4 ? (object)Op.Sep(V.Lv(id, 0, smallLen)) : (object)V.Lv(id, 0, smallLen);
            x.Insert(s, x.T("Blobs"),
                "Id", V.I32(id),
                "Name", V.TU("blob " + id + " " + V.Words(r, 40, true)),
                "Rev", V.I32(0),
                "Data", V.Lv(id, lvVer++, dataLen),
                "Body", bodyChars > 0 ? V.TU(V.LvText(id, lvVer++, bodyChars)) : null,
                "Small", small);
        }

        static void LvSetup(Ctx x)
        {
            for (int id = 1; id <= 24; id++)
            {
                if ((id - 1) % 4 == 0) x.Begin(x.A);
                InsertBlob(x, x.A, id, x.R.Range(2000, 24000), x.R.Pct(70) ? x.R.Range(500, 5000) : 0);
                if (id % 4 == 0) x.Commit(x.A);
            }
            x.Phases.Add("setup: create database, insert 24 rows with Data 2-24 KB, Body 0.5-5 K chars, Small 50-200 bytes (ids 1-4 forced separate), clean JetTerm");
        }

        static int LenOf(Ctx x, Tbl t, int id, string col)
        {
            byte[] b = x.Get(t, Ctx.KeyI32(id), col);
            return b == null ? -1 : b.Length;
        }

        static void LvWork(Ctx x)
        {
            Rng r = x.R;
            Tbl t = x.T("Blobs");
            Func<int, int> rev = id => V.ToI32(x.Get(t, Ctx.KeyI32(id), "Rev")) + 1;
            for (int id = 25; id <= 34; id++)
            {
                x.Begin(x.A); InsertBlob(x, x.A, id, r.Range(8000, 36000), r.Range(1000, 6000)); x.Commit(x.A);
            }
            for (int i = 0; i < 6; i++)   // grow
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 0 && LenOf(x, t, v, "Data") < 20000);
                int len = LenOf(x, t, id, "Data");
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.S(V.Lv(id, lvVer++, len * 2 + r.Int(4000))), "Rev", Op.S(V.I32(rev(id))));
                x.Commit(x.A);
            }
            for (int i = 0; i < 6; i++)   // shrink, some below the intrinsic size
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 4000);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.S(V.Lv(id, lvVer++, r.Range(200, 1500))), "Rev", Op.S(V.I32(rev(id))));
                x.Commit(x.A);
            }
            for (int i = 0; i < 6; i++)   // append
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") < 30000);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.LvApp(V.Lv(id, lvVer++, r.Range(3000, 10000))));
                x.Commit(x.A);
            }
            for (int i = 0; i < 6; i++)   // overwrite a range in the middle
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 6000);
                int len = LenOf(x, t, id, "Data");
                int n = r.Range(1000, 2500);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.LvOw(r.Int(len - n), V.Lv(id, lvVer++, n)));
                x.Commit(x.A);
            }
            for (int i = 0; i < 4; i++)   // truncate with JET_bitSetSizeLV
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 6000);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.LvSize(LenOf(x, t, id, "Data") / 3));
                x.Commit(x.A);
            }
            for (int i = 0; i < 3; i++)   // extend with zeroes
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 0);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.LvSize(LenOf(x, t, id, "Data") + 5000));
                x.Commit(x.A);
            }
            for (int i = 0; i < 3; i++)   // two long-value operations on one row in one update
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 3000);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.LvApp(V.Lv(id, lvVer++, 4000)), "Data", Op.LvOw(100, V.Lv(id, lvVer++, 1500)));
                x.Commit(x.A);
            }
            for (int i = 0; i < 5; i++)   // Body replace / append
            {
                int id = x.PickId(t, v => true);
                x.Begin(x.A);
                if (x.Get(t, Ctx.KeyI32(id), "Body") != null && r.Pct(50))
                    x.Update(x.A, t, Ctx.KeyI32(id), "Body", Op.LvApp(V.TU(V.LvText(id, lvVer++, r.Range(500, 3000)))));
                else
                    x.Update(x.A, t, Ctx.KeyI32(id), "Body", Op.S(V.TU(V.LvText(id, lvVer++, r.Range(200, 6000)))));
                x.Commit(x.A);
            }
            for (int i = 0; i < 3; i++)   // Small grows into the long-value tree
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Small") > 0 && LenOf(x, t, v, "Small") < 1000);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Small", Op.S(V.Lv(id, lvVer++, 6000)));
                x.Commit(x.A);
            }
            // a rolled-back transaction with long-value changes
            {
                int a = x.PickId(t, v => LenOf(x, t, v, "Data") > 0);
                int b = x.PickId(t, v => v != a);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(a), "Data", Op.LvApp(V.Lv(a, lvVer++, 9000)));
                x.Delete(x.A, t, Ctx.KeyI32(b));
                InsertBlob(x, x.A, 900, 15000, 2000);
                x.Rollback(x.A);
            }
            for (int i = 0; i < 4; i++)   // set long values to NULL
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 0);
                x.Begin(x.A);
                x.Update(x.A, t, Ctx.KeyI32(id), "Data", Op.Null(), "Rev", Op.S(V.I32(rev(id))));
                x.Commit(x.A);
            }
            for (int i = 0; i < 5; i++)   // delete rows that own long values
            {
                int id = x.PickId(t, v => LenOf(x, t, v, "Data") > 0 || LenOf(x, t, v, "Body") > 0);
                x.Begin(x.A); x.Delete(x.A, t, Ctx.KeyI32(id)); x.Commit(x.A);
            }
            x.Phases.Add("work: insert 10 rows with 8-36 KB values; grow 6, shrink 6, append 6, overwrite 6, truncate 4, extend 3, append+overwrite 3, Body replace/append 5, Small grown 3; one rolled-back transaction; set Data NULL on 4; delete 5 rows; then TerminateProcess");
        }

        // ============================================================ 06: secondary indexes

        static List<Tbl> IndexesSchema()
        {
            return new List<Tbl> {
                new Tbl("People")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Email", K.Text, K.NotNull, 120, 1252)
                    .Add("Last", K.Text, 0, 80, 1200)
                    .Add("First", K.Text, 0, 80, 1200)
                    .Add("Age", K.I16, K.Fixed)
                    .Add("Tags", K.Text, K.Tagged | K.MV, 60, 1200)
                    .Add("Score", K.I64, K.Fixed)
                    .Index("PK_People", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxEmail", "+Email", K.IdxUnique | K.IdxDisallowNull)
                    .Index("IdxName", "+Last;+First", 0)
                    .Index("IdxAge", "-Age", K.IdxIgnoreNull)
                    .Index("IdxTags", "+Tags", K.IdxIgnoreNull)
                    .Keyed("Id", "PK_People"),
                new Tbl("Orders")
                    .Add("OrderId", K.I64, K.Fixed | K.NotNull)
                    .Add("PersonId", K.I32, K.Fixed)
                    .Add("Amount", K.Cur, K.Fixed)
                    .Add("Status", K.U8, K.Fixed)
                    .Add("Code", K.Guid, K.Fixed | K.NotNull)
                    .Index("PK_Orders", "+OrderId", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxPerson", "+PersonId", 0)
                    .Index("IdxStatus", "+Status", K.IdxIgnoreNull)
                    .Index("IdxCode", "+Code", K.IdxUnique)
                    .Keyed("OrderId", "PK_Orders"),
                new Tbl("Journal")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Msg", K.Text, 0, 200, 1200)
                    .Add("At", K.DT, K.Fixed)
                    .Index("IdxJournalId", "+Id", K.IdxUnique | K.IdxDisallowNull)
                    .Index("IdxAt", "+At", 0)
                    .Keyed("Id", "IdxJournalId")
            };
        }

        static readonly string[] TagPool = { "red", "green", "blue", "admin", "user", "guest", "tokyo", "osaka", "鹿児島", "札幌", "vip", "new", "old", "ops", "dev", "qa" };
        static int emailCounter = 1;

        static void InsertPerson(Ctx x, int id)
        {
            Rng r = x.R;
            List<byte[]> tags = new List<byte[]>();
            foreach (int i in Enumerable.Range(0, TagPool.Length).OrderBy(i => r.Next()).Take(r.Int(4))) tags.Add(V.TU(TagPool[i]));
            x.Insert(x.A, x.T("People"),
                "Id", V.I32(id),
                "Email", V.TA("user" + (emailCounter++) + "@example.test"),
                "Last", V.TU(V.Words(r, 30, true)),
                "First", V.TU(V.Words(r, 20, true)),
                "Age", r.Pct(90) ? V.I16((short)r.Range(18, 90)) : null,
                "Tags", tags,
                "Score", V.I64(r.Range(0, 1000000)));
        }

        static void InsertOrder(Ctx x, long orderId, int personId)
        {
            Rng r = x.R;
            x.Insert(x.A, x.T("Orders"),
                "OrderId", V.I64(orderId),
                "PersonId", V.I32(personId),
                "Amount", V.I64(r.Range(100, 10000000)),
                "Status", r.Pct(90) ? V.U8(r.Int(6)) : null,
                "Code", r.Bytes(16));
        }

        static void InsertJournal(Ctx x, int id)
        {
            x.Insert(x.A, x.T("Journal"), "Id", V.I32(id), "Msg", V.TU(V.Words(x.R, 90, true)), "At", V.DT(x.R.Int(86400 * 30)));
        }

        static void IndexesSetup(Ctx x)
        {
            x.Begin(x.A);
            for (int id = 1; id <= 300; id++) InsertPerson(x, id);
            x.Commit(x.A);
            x.Begin(x.A);
            for (int i = 1; i <= 600; i++) { InsertOrder(x, 1000000 + i, 1 + x.R.Int(300)); if (i % 300 == 0) { x.Commit(x.A); x.Begin(x.A); } }
            for (int id = 1; id <= 200; id++) InsertJournal(x, id);
            x.Commit(x.A);
            x.Phases.Add("setup: create database, People 300, Orders 600, Journal 200 rows, clean JetTerm");
        }

        static void IndexesWork(Ctx x)
        {
            Rng r = x.R;
            Tbl p = x.T("People"), o = x.T("Orders"), j = x.T("Journal");
            int nextPerson = 1000, nextJournal = 1000;
            long nextOrder = 2000000;
            for (int tx = 0; tx < 100; tx++)
            {
                x.Begin(x.A);
                int nOps = 3 + r.Int(6);
                for (int k = 0; k < nOps; k++)
                {
                    int what = r.Int(13);
                    if (what == 0) { int id = x.PickId(p, v => true); x.Update(x.A, p, Ctx.KeyI32(id), "Email", Op.S(V.TA("user" + (emailCounter++) + "@example.test"))); }
                    else if (what == 1) { int id = x.PickId(p, v => true); x.Update(x.A, p, Ctx.KeyI32(id), "Last", Op.S(V.TU(V.Words(r, 30, true))), "First", Op.S(V.TU(V.Words(r, 20, true)))); }
                    else if (what == 2) { int id = x.PickId(p, v => true); x.Update(x.A, p, Ctx.KeyI32(id), "Age", r.Pct(80) ? Op.S(V.I16((short)r.Range(18, 90))) : Op.Null()); }
                    else if (what == 3)
                    {
                        int id = x.PickId(p, v => true);
                        string key = Ctx.KeyI32(id);
                        List<byte[]> cur = x.GetMv(p, key, "Tags");
                        List<string> have = cur.Select(b => Encoding.Unicode.GetString(b)).ToList();
                        List<string> free = TagPool.Where(tg => !have.Contains(tg)).ToList();
                        int kind = r.Int(3);
                        if (cur.Count == 0 || kind == 0) x.Update(x.A, p, key, "Tags", Op.MvAdd(V.TU(free[r.Int(free.Count)])));
                        else if (kind == 1) x.Update(x.A, p, key, "Tags", Op.MvDel(1 + r.Int(cur.Count)));
                        else x.Update(x.A, p, key, "Tags", Op.MvSet(1 + r.Int(cur.Count), V.TU(free[r.Int(free.Count)])));
                    }
                    else if (what == 4) InsertPerson(x, nextPerson++);
                    else if (what == 5) { if (x.Ids(p).Count > 200) x.Delete(x.A, p, Ctx.KeyI32(x.PickId(p, v => true))); }
                    else if (what == 6) InsertOrder(x, nextOrder++, x.PickId(p, v => true));
                    else if (what == 7) { string key = x.Keys(o)[r.Int(x.Keys(o).Count)]; x.Update(x.A, o, key, "Status", r.Pct(85) ? Op.S(V.U8(r.Int(6))) : Op.Null()); }
                    else if (what == 8) { string key = x.Keys(o)[r.Int(x.Keys(o).Count)]; x.Update(x.A, o, key, "PersonId", Op.S(V.I32(x.PickId(p, v => true))), "Code", Op.S(r.Bytes(16))); }
                    else if (what == 9) { List<string> keys = x.Keys(o); if (keys.Count > 400) x.Delete(x.A, o, keys[r.Int(keys.Count)]); }
                    else if (what == 10) InsertJournal(x, nextJournal++);
                    else if (what == 11) { if (x.Ids(j).Count > 100) x.Delete(x.A, j, Ctx.KeyI32(x.PickId(j, v => true))); }
                    else { int id = x.PickId(j, v => true); x.Update(x.A, j, Ctx.KeyI32(id), "Msg", Op.S(V.TU(V.Words(r, 90, true))), "At", Op.S(V.DT(r.Int(86400 * 30)))); }
                }
                if (r.Pct(5)) x.Rollback(x.A); else x.Commit(x.A);
            }
            x.Phases.Add("work: 100 transactions of 3-8 random operations over People/Orders/Journal (indexed-column updates, inserts, deletes; about 5% rolled back); then TerminateProcess");
        }

        // ============================================================ 07: escrow, rollback, nested, uncommitted

        static List<Tbl> AccountsSchema()
        {
            return new List<Tbl> {
                new Tbl("Accounts")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Name", K.Text, 0, 200, 1200)
                    .Add("Balance", K.I32, K.Fixed | K.Escrow, 0, 0, V.I32(0))
                    .Add("Total", K.I64, K.Fixed | K.Escrow, 0, 0, V.I64(1000))
                    .Add("Status", K.U8, K.Fixed)
                    .Add("Notes", K.LBin, K.Tagged)
                    .Add("Tags", K.Text, K.Tagged | K.MV, 60, 1200)
                    .Index("PK_Accounts", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Keyed("Id", "PK_Accounts"),
                new Tbl("Audit")
                    .Add("Seq", K.I32, K.Fixed | K.NotNull | K.AutoInc)
                    .Add("AccountId", K.I32, K.Fixed)
                    .Add("Delta", K.I32, K.Fixed)
                    .Add("Memo", K.Text, 0, 100, 1252)
                    .Index("PK_Audit", "+Seq", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxAccount", "+AccountId", 0)
                    .Keyed("Seq", "PK_Audit")
            };
        }

        static void InsertAccount(Ctx x, Sess s, int id)
        {
            Rng r = x.R;
            x.Insert(s, x.T("Accounts"),
                "Id", V.I32(id),
                "Name", V.TU("acct " + id + " " + V.Words(r, 40, true)),
                "Status", V.U8(r.Int(4)),
                "Notes", r.Pct(60) ? V.Lv(id, 0, r.Range(100, 8000)) : null,
                "Tags", new List<byte[]> { V.TU("t" + r.Int(10)) });
        }

        static void Audit(Ctx x, Sess s, int acct, int delta, string memo)
        {
            x.Insert(s, x.T("Audit"), "AccountId", V.I32(acct), "Delta", V.I32(delta), "Memo", V.TA(memo));
        }

        static void AccountsSetup(Ctx x)
        {
            x.Begin(x.A);
            for (int id = 1; id <= 120; id++) { InsertAccount(x, x.A, id); if (id % 60 == 0) { x.Commit(x.A); x.Begin(x.A); } }
            x.Commit(x.A);
            x.Phases.Add("setup: create database, insert Accounts 1-120, clean JetTerm");
        }

        // A's ordinary committed work: escrow on 1-20 (shared with B), anything on 21-100.
        static void AccountsATx(Ctx x, int n)
        {
            Rng r = x.R;
            Tbl acc = x.T("Accounts");
            for (int i = 0; i < n; i++)
            {
                x.Begin(x.A);
                int k = 1 + r.Int(3);
                for (int j = 0; j < k; j++)
                {
                    int id = r.Pct(50) ? 1 + r.Int(20) : x.PickId(acc, v => v >= 21 && v <= 100);
                    int d = r.Range(-500, 500);
                    x.Escrow(x.A, acc, Ctx.KeyI32(id), "Balance", d);
                    x.Escrow(x.A, acc, Ctx.KeyI32(id), "Total", Math.Abs(d) * 1000L);
                    Audit(x, x.A, id, d, "tx " + x.TxCommitted + " acct " + id);
                }
                if (r.Pct(30))
                {
                    int id = x.PickId(acc, v => v >= 21 && v <= 100);
                    x.Update(x.A, acc, Ctx.KeyI32(id), "Name", Op.S(V.TU("acct " + id + " " + V.Words(r, 40, true))), "Notes", Op.S(V.Lv(id, i + 1, r.Range(100, 6000))));
                }
                x.Commit(x.A);
            }
        }

        static void AccountsWork(Ctx x)
        {
            Rng r = x.R;
            Tbl acc = x.T("Accounts");
            Tbl aud = x.T("Audit");
            AccountsATx(x, 30);
            // explicit rollbacks
            for (int i = 0; i < 12; i++)
            {
                x.Begin(x.A);
                InsertAccount(x, x.A, 5000 + i);
                int u = x.PickId(acc, v => v >= 21 && v <= 100);
                x.Update(x.A, acc, Ctx.KeyI32(u), "Name", Op.S(V.TU("rolled back " + i)), "Notes", Op.S(V.Lv(u, 50 + i, 9000)));
                x.Delete(x.A, acc, Ctx.KeyI32(x.PickId(acc, v => v >= 21 && v <= 100 && v != u)));
                x.Escrow(x.A, acc, Ctx.KeyI32(1 + r.Int(20)), "Balance", 12345);
                Audit(x, x.A, u, 1, "rolled back");
                x.Rollback(x.A);
            }
            // nested transactions
            for (int i = 0; i < 4; i++)
            {
                // inner rolled back, outer committed
                x.Begin(x.A);
                int a = x.PickId(acc, v => v >= 21 && v <= 100);
                x.Escrow(x.A, acc, Ctx.KeyI32(a), "Balance", 10);
                Audit(x, x.A, a, 10, "outer keep");
                x.Begin(x.A);
                x.Update(x.A, acc, Ctx.KeyI32(a), "Status", Op.S(V.U8(200)));
                InsertAccount(x, x.A, 6000 + i);
                x.Delete(x.A, acc, Ctx.KeyI32(x.PickId(acc, v => v >= 21 && v <= 100 && v != a)));
                x.Rollback(x.A);
                x.Update(x.A, acc, Ctx.KeyI32(a), "Tags", Op.MvAdd(V.TU("nested" + i)));
                x.Commit(x.A);

                // inner committed, outer rolled back
                x.Begin(x.A);
                int b = x.PickId(acc, v => v >= 21 && v <= 100);
                x.Update(x.A, acc, Ctx.KeyI32(b), "Name", Op.S(V.TU("outer rolled back")));
                x.Begin(x.A);
                InsertAccount(x, x.A, 7000 + i);
                x.Escrow(x.A, acc, Ctx.KeyI32(b), "Total", 77);
                x.Commit(x.A);
                x.Rollback(x.A);

                // three levels: innermost rolled back, middle and outer committed
                x.Begin(x.A);
                int c = x.PickId(acc, v => v >= 21 && v <= 100);
                Audit(x, x.A, c, 1, "level 1");
                x.Begin(x.A);
                Audit(x, x.A, c, 2, "level 2");
                x.Escrow(x.A, acc, Ctx.KeyI32(c), "Balance", 2);
                x.Begin(x.A);
                Audit(x, x.A, c, 3, "level 3 rolled back");
                x.Escrow(x.A, acc, Ctx.KeyI32(c), "Balance", 3000);
                x.Update(x.A, acc, Ctx.KeyI32(c), "Notes", Op.LvApp(V.Lv(c, 99, 5000)));
                x.Rollback(x.A);
                x.Commit(x.A);
                x.Commit(x.A);
            }
            // session B: open transaction at the crash. B owns ids 101-115 and 9001-9020; escrow on 1-20 is shared.
            x.Begin(x.B);
            for (int id = 9001; id <= 9010; id++) InsertAccount(x, x.B, id);
            for (int id = 101; id <= 105; id++)
                x.Update(x.B, acc, Ctx.KeyI32(id), "Name", Op.S(V.TU("uncommitted rename " + id)), "Tags", Op.MvAdd(V.TU("uncommitted")));
            x.Update(x.B, acc, Ctx.KeyI32(106), "Notes", Op.S(V.Lv(106, 500, 12000)));
            x.Update(x.B, acc, Ctx.KeyI32(107), "Notes", Op.LvApp(V.Lv(107, 501, 7000)));
            x.Update(x.B, acc, Ctx.KeyI32(108), "Notes", Op.Null());
            for (int id = 111; id <= 113; id++) x.Delete(x.B, acc, Ctx.KeyI32(id));
            for (int id = 1; id <= 5; id++) x.Escrow(x.B, acc, Ctx.KeyI32(id), "Balance", 100000);
            Audit(x, x.B, 101, 100000, "uncommitted audit");
            AccountsATx(x, 3);   // committed, interleaved with B's open transaction
            for (int id = 9011; id <= 9020; id++) InsertAccount(x, x.B, id);
            x.Update(x.B, acc, Ctx.KeyI32(109), "Status", Op.S(V.U8(99)), "Notes", Op.S(V.Lv(109, 502, 3000)));
            for (int id = 114; id <= 115; id++) x.Delete(x.B, acc, Ctx.KeyI32(id));
            for (int id = 6; id <= 10; id++) x.Escrow(x.B, acc, Ctx.KeyI32(id), "Total", 555);
            Audit(x, x.B, 102, 2, "uncommitted audit 2");
            AccountsATx(x, 2);   // the last committed transactions; their commits flush B's records too
            x.Notes.Add("Session B's transaction is still open when the process is killed; every operation of it is listed under uncommitted and must be undone by recovery. B's Audit inserts consumed autoincrement values, so A's later Audit rows have gaps in Seq.");
            x.Phases.Add("work: 30 committed transactions (escrow + Audit inserts + some updates), 12 explicit rollbacks, 4x3 nested-transaction patterns, then session B opens a transaction (inserts, updates, LV changes, deletes, escrow, autoinc insert) interleaved with 5 more committed transactions of session A; then TerminateProcess");
        }

        // ============================================================ 08: big transaction

        static List<Tbl> BulkSchema()
        {
            return new List<Tbl> {
                new Tbl("Bulk")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Grp", K.I32, K.Fixed)
                    .Add("Payload", K.Bin, 0, 255)
                    .Add("Txt", K.Text, 0, 255, 1252)
                    .Index("PK_Bulk", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxGrp", "+Grp", 0)
                    .Keyed("Id", "PK_Bulk")
            };
        }

        static void InsertBulk(Ctx x, int id)
        {
            Rng r = x.R;
            x.Insert(x.A, x.T("Bulk"), "Id", V.I32(id), "Grp", V.I32(r.Int(30)), "Payload", V.Payload(r, r.Range(150, 255), id), "Txt", V.TA(V.Words(r, 200, false)));
        }

        static void BulkSetup(Ctx x)
        {
            x.Begin(x.A);
            for (int id = 1; id <= 200; id++) InsertBulk(x, id);
            x.Commit(x.A);
            x.Phases.Add("setup: create database, insert Bulk 1-200, clean JetTerm");
        }

        static void BulkWork(Ctx x)
        {
            Rng r = x.R;
            Tbl t = x.T("Bulk");
            for (int i = 0; i < 10; i++)
            {
                x.Begin(x.A);
                InsertBulk(x, 1000 + i);
                x.Update(x.A, t, Ctx.KeyI32(x.PickId(t, v => v <= 200)), "Grp", Op.S(V.I32(r.Int(30))));
                x.Commit(x.A);
            }
            string before = x.LogFiles();
            int genBefore = x.LogGenerationsOnDisk();
            x.Begin(x.A);
            for (int i = 0; i < 500; i++) InsertBulk(x, 10000 + i);
            for (int i = 0; i < 80; i++)
                x.Update(x.A, t, Ctx.KeyI32(x.PickId(t, v => v < 10000)), "Payload", Op.S(V.Payload(r, r.Range(100, 255), i)), "Txt", Op.S(V.TA(V.Words(r, 150, false))));
            x.Commit(x.A);
            string after = x.LogFiles();
            int genAfter = x.LogGenerationsOnDisk();
            x.ExtraJson.Add("\"big_transaction\":{\"inserts\":500,\"updates\":80,\"log_files_before_begin\":" + J.Str(before) +
                ",\"log_files_after_commit\":" + J.Str(after) + ",\"current_generation_at_begin\":" + genBefore +
                ",\"current_generation_at_commit\":" + genAfter + "}");
            for (int i = 0; i < 6; i++)
            {
                x.Begin(x.A);
                InsertBulk(x, 20000 + i);
                x.Delete(x.A, t, Ctx.KeyI32(x.PickId(t, v => v >= 10000 && v < 20000)));
                x.Commit(x.A);
            }
            x.Phases.Add("work: 10 small committed transactions; one committed transaction of 500 inserts + 80 updates; 6 small committed transactions (insert + delete); then TerminateProcess");
        }

        // ============================================================ 09 / 12: mixed

        static List<Tbl> MixedSchema()
        {
            return new List<Tbl> {
                new Tbl("Main")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Cat", K.I32, K.Fixed)
                    .Add("Name", K.Text, 0, 120, 1200)
                    .Add("Amount", K.I64, K.Fixed)
                    .Add("When", K.DT, K.Fixed)
                    .Add("Flag", K.Bit, K.Fixed)
                    .Add("Note", K.Text, 0, 255, 1252)
                    .Add("Doc", K.LBin, K.Tagged)
                    .Add("Mv", K.I32, K.Tagged | K.MV)
                    .Add("Hits", K.I32, K.Fixed | K.Escrow, 0, 0, V.I32(0))
                    .Index("PK_Main", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxCat", "+Cat;-Amount", 0)
                    .Index("IdxName", "+Name", K.IdxIgnoreNull)
                    .Keyed("Id", "PK_Main"),
                new Tbl("Child")
                    .Add("Seq", K.I32, K.Fixed | K.NotNull | K.AutoInc)
                    .Add("MainId", K.I32, K.Fixed)
                    .Add("Val", K.Bin, 0, 120)
                    .Index("PK_Child", "+Seq", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxMain", "+MainId", 0)
                    .Keyed("Seq", "PK_Child")
            };
        }

        static void InsertMain(Ctx x, Sess s, int id)
        {
            Rng r = x.R;
            List<byte[]> mv = new List<byte[]>();
            int n = r.Int(4);
            for (int i = 0; i < n; i++) mv.Add(V.I32(id * 10 + i));
            x.Insert(s, x.T("Main"),
                "Id", V.I32(id),
                "Cat", V.I32(r.Int(12)),
                "Name", r.Pct(90) ? V.TU(V.Words(r, 50, true)) : null,
                "Amount", V.I64(r.Range(-1000000, 1000000)),
                "When", V.DT(id * 300L),
                "Flag", V.Bit(r.Pct(50)),
                "Note", r.Pct(60) ? V.TA(V.Words(r, 200, false)) : null,
                "Doc", r.Pct(25) ? V.Lv(id, 0, r.Range(200, 12000)) : null,
                "Mv", mv);
        }

        static void MixedSetup(Ctx x, int rows)
        {
            Tbl c = x.T("Child");
            x.Begin(x.A);
            for (int id = 1; id <= rows; id++)
            {
                InsertMain(x, x.A, id);
                x.Insert(x.A, c, "MainId", V.I32(id), "Val", V.Payload(x.R, x.R.Range(10, 120), id));
                if (id % 100 == 0) { x.Commit(x.A); x.Begin(x.A); }
            }
            x.Commit(x.A);
            x.Phases.Add("setup: create database, insert Main 1-" + rows + " and one Child row each, clean JetTerm");
        }

        // Ids 1-10 are updated, 11-15 deleted and 16-20 escrowed by session B at the end; A only escrows 16-20
        // (escrow updates of two sessions do not conflict) and never touches 1-15.
        static void MixedOp(Ctx x, ref int nextId, int ver)
        {
            Rng r = x.R;
            Tbl m = x.T("Main"), c = x.T("Child");
            Func<int, bool> free = v => v > 20;
            int what = r.Int(12);
            if (what < 2) InsertMain(x, x.A, nextId++);
            else if (what == 2)
            {
                int id = x.PickId(m, free);
                x.Update(x.A, m, Ctx.KeyI32(id), "Amount", Op.S(V.I64(r.Range(-1000000, 1000000))), "Cat", Op.S(V.I32(r.Int(12))), "Flag", Op.S(V.Bit(r.Pct(50))));
            }
            else if (what == 3)
            {
                int id = x.PickId(m, free);
                x.Update(x.A, m, Ctx.KeyI32(id), "Name", r.Pct(85) ? Op.S(V.TU(V.Words(r, 50, true))) : Op.Null(), "Note", Op.S(V.TA(V.Words(r, r.Range(5, 250), false))));
            }
            else if (what == 4)
            {
                int id = x.PickId(m, free);
                string key = Ctx.KeyI32(id);
                int cnt = x.GetMv(m, key, "Mv").Count;
                if (cnt == 0 || r.Pct(40)) x.Update(x.A, m, key, "Mv", Op.MvAdd(V.I32(r.Int(1000000))));
                else if (r.Pct(50)) x.Update(x.A, m, key, "Mv", Op.MvDel(1 + r.Int(cnt)));
                else x.Update(x.A, m, key, "Mv", Op.MvSet(1 + r.Int(cnt), V.I32(r.Int(1000000))));
            }
            else if (what == 5)
            {
                int id = x.PickId(m, free);
                string key = Ctx.KeyI32(id);
                byte[] doc = x.Get(m, key, "Doc");
                int k = r.Int(5);
                if (doc == null || k == 0) x.Update(x.A, m, key, "Doc", Op.S(V.Lv(id, ver, r.Range(200, 14000))));
                else if (k == 1) x.Update(x.A, m, key, "Doc", Op.LvApp(V.Lv(id, ver, r.Range(500, 5000))));
                else if (k == 2 && doc.Length > 600) x.Update(x.A, m, key, "Doc", Op.LvOw(r.Int(doc.Length - 500), V.Lv(id, ver, 500)));
                else if (k == 3) x.Update(x.A, m, key, "Doc", Op.LvSize(Math.Max(1, doc.Length / 2)));
                else x.Update(x.A, m, key, "Doc", Op.Null());
            }
            else if (what == 6) { if (x.Ids(m).Count > 250) x.Delete(x.A, m, Ctx.KeyI32(x.PickId(m, free))); }
            else if (what == 7 || what == 8) x.Escrow(x.A, m, Ctx.KeyI32(x.PickId(m, v => v > 15)), "Hits", r.Range(1, 50));
            else if (what == 9) x.Insert(x.A, c, "MainId", V.I32(x.PickId(m, free)), "Val", V.Payload(r, r.Range(10, 120), ver));
            else if (what == 10) { List<string> keys = x.Keys(c); if (keys.Count > 100) x.Delete(x.A, c, keys[r.Int(keys.Count)]); }
            else
            {
                string key = x.Keys(c)[r.Int(x.Keys(c).Count)];
                x.Update(x.A, c, key, "Val", Op.S(V.Payload(r, r.Range(10, 120), ver)));
            }
        }

        static void MixedWork(Ctx x, int nTx, bool withUncommitted)
        {
            Rng r = x.R;
            Tbl m = x.T("Main"), c = x.T("Child");
            int nextId = 10000;
            for (int tx = 0; tx < nTx; tx++)
            {
                if (tx == nTx / 2)
                {
                    x.Begin(x.A);
                    for (int k = 0; k < 120; k++) MixedOp(x, ref nextId, 1000 + k);
                    x.Commit(x.A);
                    continue;
                }
                x.Begin(x.A);
                int n = 1 + r.Int(6);
                for (int k = 0; k < n; k++) MixedOp(x, ref nextId, tx);
                if (r.Pct(5))
                {
                    x.Begin(x.A);
                    for (int k = 0; k < 3; k++) MixedOp(x, ref nextId, tx);
                    x.Rollback(x.A);
                    MixedOp(x, ref nextId, tx);
                }
                if (r.Pct(10)) x.Rollback(x.A); else x.Commit(x.A);
            }
            if (withUncommitted)
            {
                x.Begin(x.B);
                for (int id = 90001; id <= 90003; id++) InsertMain(x, x.B, id);
                for (int id = 1; id <= 10; id++)
                {
                    string key = Ctx.KeyI32(id);
                    x.Update(x.B, m, key, "Name", Op.S(V.TU("uncommitted " + id)), "Doc", Op.S(V.Lv(id, 777, 9000)), "Mv", Op.MvAdd(V.I32(-id)));
                }
                for (int id = 11; id <= 15; id++) x.Delete(x.B, m, Ctx.KeyI32(id));
                for (int id = 16; id <= 20; id++) x.Escrow(x.B, m, Ctx.KeyI32(id), "Hits", 1000000);
                x.Insert(x.B, c, "MainId", V.I32(1), "Val", V.TA("uncommitted child"));
                x.Begin(x.A);
                MixedOp(x, ref nextId, 5000);
                x.Commit(x.A);
                x.Notes.Add("Session B's transaction is open at the crash; its operations are listed under uncommitted.");
            }
            x.Phases.Add("work: " + nTx + " transactions of 1-6 random operations (about 10% rolled back, 5% with a rolled-back nested level, one transaction of 120 operations)" +
                (withUncommitted ? "; then session B leaves a transaction open (3 inserts, 10 updates with LV and MV changes, 5 deletes, 5 escrow updates, 1 autoinc insert) and A commits one more transaction" : "") +
                "; then TerminateProcess");
        }

        // ============================================================ 10: SRUM-like

        const string AppUsage = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
        const string NetUsage = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";

        static List<Tbl> SrumSchema()
        {
            Tbl app = new Tbl(AppUsage)
                .Add("AutoIncId", K.I32, K.Fixed | K.NotNull | K.AutoInc)
                .Add("TimeStamp", K.DT, K.Fixed)
                .Add("AppId", K.I32, K.Fixed)
                .Add("UserId", K.I32, K.Fixed)
                .Add("ForegroundCycleTime", K.I64, K.Fixed)
                .Add("BackgroundCycleTime", K.I64, K.Fixed)
                .Add("FaceTime", K.I64, K.Fixed)
                .Add("ForegroundContextSwitches", K.I32, K.Fixed)
                .Add("BackgroundContextSwitches", K.I32, K.Fixed)
                .Add("ForegroundBytesRead", K.I64, K.Fixed)
                .Add("ForegroundBytesWritten", K.I64, K.Fixed)
                .Add("ForegroundNumReadOperations", K.I32, K.Fixed)
                .Add("ForegroundNumWriteOperations", K.I32, K.Fixed)
                .Add("ForegroundNumberOfFlushes", K.I32, K.Fixed)
                .Add("BackgroundBytesRead", K.I64, K.Fixed)
                .Add("BackgroundBytesWritten", K.I64, K.Fixed)
                .Add("BackgroundNumReadOperations", K.I32, K.Fixed)
                .Add("BackgroundNumWriteOperations", K.I32, K.Fixed)
                .Add("BackgroundNumberOfFlushes", K.I32, K.Fixed)
                .Index("PK_AutoIncId", "+AutoIncId", K.IdxPrimary | K.IdxDisallowNull)
                .Index("IdxTimeStamp", "+TimeStamp", 0)
                .Keyed("AutoIncId", "PK_AutoIncId");
            Tbl net = new Tbl(NetUsage)
                .Add("AutoIncId", K.I32, K.Fixed | K.NotNull | K.AutoInc)
                .Add("TimeStamp", K.DT, K.Fixed)
                .Add("AppId", K.I32, K.Fixed)
                .Add("UserId", K.I32, K.Fixed)
                .Add("InterfaceLuid", K.I64, K.Fixed)
                .Add("L2ProfileId", K.I32, K.Fixed)
                .Add("L2ProfileFlags", K.I32, K.Fixed)
                .Add("BytesSent", K.I64, K.Fixed)
                .Add("BytesRecvd", K.I64, K.Fixed)
                .Index("PK_AutoIncId", "+AutoIncId", K.IdxPrimary | K.IdxDisallowNull)
                .Index("IdxTimeStamp", "+TimeStamp", 0)
                .Keyed("AutoIncId", "PK_AutoIncId");
            return new List<Tbl> {
                new Tbl("SruDbIdMapTable")
                    .Add("IdType", K.U8, K.Fixed)
                    .Add("IdIndex", K.I32, K.Fixed | K.NotNull)
                    .Add("IdBlob", K.LBin, K.Tagged)
                    .Index("PK_IdIndex", "+IdIndex", K.IdxPrimary | K.IdxDisallowNull)
                    .Index("IdxTypeIndex", "+IdType;+IdIndex", 0)
                    .Keyed("IdIndex", "PK_IdIndex"),
                app,
                net,
                new Tbl("SruDbCheckpointTable")
                    .Add("Id", K.I32, K.Fixed | K.NotNull)
                    .Add("Time", K.DT, K.Fixed)
                    .Add("Count", K.I32, K.Fixed)
                    .Index("PK_Id", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                    .Keyed("Id", "PK_Id")
            };
        }

        static int srumNextId = 1;
        static readonly List<int> srumApps = new List<int>();
        static readonly List<int> srumUsers = new List<int>();

        static void SrumAddId(Ctx x, int type, byte[] blob)
        {
            int idx = srumNextId++;
            x.Insert(x.A, x.T("SruDbIdMapTable"), "IdType", V.U8(type), "IdIndex", V.I32(idx), "IdBlob", blob);
            if (type == 3) srumUsers.Add(idx); else srumApps.Add(idx);
        }

        static byte[] SidBlob(Rng r, int rid)
        {
            byte[] b = new byte[28];
            b[0] = 1; b[1] = 5; b[7] = 5;
            BitConverter.GetBytes(21).CopyTo(b, 8);
            BitConverter.GetBytes((uint)(1000000000 + r.Int(1000000))).CopyTo(b, 12);
            BitConverter.GetBytes((uint)(2000000000 + r.Int(1000000))).CopyTo(b, 16);
            BitConverter.GetBytes((uint)(3000000 + r.Int(1000000))).CopyTo(b, 20);
            BitConverter.GetBytes(rid).CopyTo(b, 24);
            return b;
        }

        static void SrumAddApp(Ctx x, int n)
        {
            string path = "\\Device\\HarddiskVolume3\\Program Files\\Example App " + n + "\\app" + n + ".exe";
            SrumAddId(x, x.R.Pct(80) ? 0 : 2, V.TU(path.ToLowerInvariant() + "\0"));
        }

        static void SrumHour(Ctx x, int hour)
        {
            Rng r = x.R;
            Tbl app = x.T(AppUsage), net = x.T(NetUsage), ck = x.T("SruDbCheckpointTable");
            long ts = hour * 3600L;
            x.Begin(x.A);
            int apps = r.Range(8, 16);
            foreach (int a in srumApps.OrderBy(v => r.Next()).Take(apps).ToList())
            {
                x.Insert(x.A, app,
                    "TimeStamp", V.DT(ts), "AppId", V.I32(a), "UserId", V.I32(srumUsers[r.Int(srumUsers.Count)]),
                    "ForegroundCycleTime", V.I64((long)r.Int(1000000000) * 10), "BackgroundCycleTime", V.I64((long)r.Int(100000000) * 10),
                    "FaceTime", V.I64((long)r.Int(36000000) * 100), "ForegroundContextSwitches", V.I32(r.Int(100000)),
                    "BackgroundContextSwitches", V.I32(r.Int(10000)), "ForegroundBytesRead", V.I64((long)r.Int(1000000) * 4096),
                    "ForegroundBytesWritten", V.I64((long)r.Int(100000) * 4096), "ForegroundNumReadOperations", V.I32(r.Int(50000)),
                    "ForegroundNumWriteOperations", V.I32(r.Int(20000)), "ForegroundNumberOfFlushes", V.I32(r.Int(100)),
                    "BackgroundBytesRead", V.I64((long)r.Int(100000) * 4096), "BackgroundBytesWritten", V.I64((long)r.Int(10000) * 4096),
                    "BackgroundNumReadOperations", V.I32(r.Int(5000)), "BackgroundNumWriteOperations", V.I32(r.Int(2000)),
                    "BackgroundNumberOfFlushes", V.I32(r.Int(10)));
            }
            x.Commit(x.A);
            x.Begin(x.A);
            int nets = r.Range(3, 7);
            for (int i = 0; i < nets; i++)
            {
                x.Insert(x.A, net,
                    "TimeStamp", V.DT(ts), "AppId", V.I32(srumApps[r.Int(srumApps.Count)]), "UserId", V.I32(srumUsers[r.Int(srumUsers.Count)]),
                    "InterfaceLuid", V.I64(0x0006000000000000L + r.Int(4)), "L2ProfileId", V.I32(r.Int(5)), "L2ProfileFlags", V.I32(0),
                    "BytesSent", V.I64((long)r.Int(100000000)), "BytesRecvd", V.I64((long)r.Int(1000000000)));
            }
            x.Update(x.A, ck, Ctx.KeyI32(1), "Time", Op.S(V.DT(ts)), "Count", Op.S(V.I32(hour)));
            x.Commit(x.A);
        }

        static void SrumSetup(Ctx x)
        {
            srumNextId = 1; srumApps.Clear(); srumUsers.Clear();
            x.Begin(x.A);
            for (int u = 0; u < 4; u++) SrumAddId(x, 3, SidBlob(x.R, 1001 + u));
            for (int a = 0; a < 36; a++) SrumAddApp(x, a);
            x.Insert(x.A, x.T("SruDbCheckpointTable"), "Id", V.I32(1), "Time", V.DT(0), "Count", V.I32(0));
            x.Commit(x.A);
            for (int h = 0; h < 12; h++) SrumHour(x, h);
            x.Phases.Add("setup: create database and the four tables, 40 id-map entries (4 users, 36 apps), 12 hourly batches, clean JetTerm");
        }

        static void SrumWork(Ctx x)
        {
            if (srumApps.Count == 0)
            {
                // Second phase in the same process: rebuild the id lists from the model.
                Tbl idm = x.T("SruDbIdMapTable");
                foreach (string k in x.Keys(idm))
                {
                    int idx = V.ToI32(V.FromHex(k));
                    if (x.Get(idm, k, "IdType")[0] == 3) srumUsers.Add(idx); else srumApps.Add(idx);
                    srumNextId = Math.Max(srumNextId, idx + 1);
                }
            }
            Tbl app = x.T(AppUsage), net = x.T(NetUsage);
            int nApp = 36;
            for (int h = 12; h < 36; h++)
            {
                if (h % 6 == 0)
                {
                    x.Begin(x.A);
                    SrumAddApp(x, nApp++);
                    x.Commit(x.A);
                }
                SrumHour(x, h);
                if (h % 8 == 0)
                {
                    // prune the oldest rows, as SRUM does
                    double cutoff = V.Epoch.AddSeconds((h - 16) * 3600L).ToOADate();
                    x.Begin(x.A);
                    foreach (Tbl t in new[] { app, net })
                        foreach (string k in x.Keys(t))
                            if (BitConverter.ToDouble(x.Get(t, k, "TimeStamp"), 0) < cutoff) x.Delete(x.A, t, k);
                    x.Commit(x.A);
                }
            }
            x.Phases.Add("work: 24 more hourly batches (app usage rows, network rows, checkpoint-row update), a new id-map entry every 6 hours, pruning of rows older than 16 hours every 8 hours; then TerminateProcess");
        }

        // ============================================================ 11: NTDS-like

        static readonly string[] NtdsTagged = BuildNtdsTagged();

        static string[] BuildNtdsTagged()
        {
            // name prefix letters follow the NTDS convention: m text, j integer, q large integer, k binary, f long binary, b multi-valued integer
            List<string> l = new List<string>();
            string[] kinds = { "m", "j", "q", "k", "f", "b", "m", "j" };
            for (int i = 0; i < 48; i++) l.Add("ATT" + kinds[i % kinds.Length] + (589800 + i * 7).ToString(CultureInfo.InvariantCulture));
            return l.ToArray();
        }

        static List<Tbl> NtdsSchema()
        {
            Tbl t = new Tbl("datatable")
                .Add("DNT_col", K.I32, K.Fixed | K.NotNull)
                .Add("PDNT_col", K.I32, K.Fixed)
                .Add("time_col", K.DT, K.Fixed)
                .Add("RDNtyp_col", K.I32, K.Fixed)
                .Add("cnt_col", K.I32, K.Fixed)
                .Add("NCDNT_col", K.I32, K.Fixed)
                .Add("OBJ_col", K.Bit, K.Fixed);
            foreach (string n in NtdsTagged)
            {
                switch (n[3])
                {
                    case 'm': t.Add(n, K.Text, K.Tagged, 255, 1200); break;
                    case 'j': t.Add(n, K.I32, K.Tagged); break;
                    case 'q': t.Add(n, K.I64, K.Tagged); break;
                    case 'k': t.Add(n, K.Bin, K.Tagged, 255); break;
                    case 'f': t.Add(n, K.LBin, K.Tagged); break;
                    case 'b': t.Add(n, K.I32, K.Tagged | K.MV); break;
                }
            }
            t.Index("DNT_index", "+DNT_col", K.IdxPrimary | K.IdxDisallowNull)
             .Index("PDNT_index", "+PDNT_col;+RDNtyp_col", 0)
             .Index("INDEX_" + NtdsTagged[0], "+" + NtdsTagged[0], K.IdxIgnoreNull)
             .Keyed("DNT_col", "DNT_index");
            return new List<Tbl> { t };
        }

        static object NtdsValue(Rng r, string n, int dnt, int ver)
        {
            switch (n[3])
            {
                case 'm': return V.TU("CN=" + V.Words(r, 40, true) + " " + dnt + "." + ver);
                case 'j': return V.I32(r.Int(1 << 30));
                case 'q': return V.I64(((long)r.Next()) >> 4);
                case 'k': return V.Payload(r, r.Range(16, 200), dnt + ver);
                case 'f': return V.Lv(dnt, ver, r.Range(100, 3000));
                case 'b':
                    List<byte[]> l = new List<byte[]>();
                    int c = 1 + r.Int(4);
                    for (int i = 0; i < c; i++) l.Add(V.I32(dnt * 100 + ver * 10 + i));
                    return l;
            }
            throw new Exception(n);
        }

        static void InsertNtds(Ctx x, int dnt)
        {
            Rng r = x.R;
            List<object> kv = new List<object> {
                "DNT_col", V.I32(dnt), "PDNT_col", V.I32(dnt < 10 ? 2 : 2 + r.Int(8)), "time_col", V.DT(dnt * 1000L),
                "RDNtyp_col", V.I32(3), "cnt_col", V.I32(r.Int(5)), "NCDNT_col", V.I32(2), "OBJ_col", V.Bit(true) };
            foreach (string n in NtdsTagged.OrderBy(v => r.Next()).Take(r.Range(8, 24)).ToList())
            {
                kv.Add(n); kv.Add(NtdsValue(r, n, dnt, 0));
            }
            x.Insert(x.A, x.T("datatable"), kv.ToArray());
        }

        static void NtdsSetup(Ctx x)
        {
            x.Begin(x.A);
            for (int d = 3; d < 253; d++) { InsertNtds(x, d); if (d % 125 == 0) { x.Commit(x.A); x.Begin(x.A); } }
            x.Commit(x.A);
            x.Phases.Add("setup: create database, insert 250 objects with 8-23 of the 48 tagged attributes each, clean JetTerm");
        }

        static void NtdsWork(Ctx x)
        {
            Rng r = x.R;
            Tbl t = x.T("datatable");
            int next = 1000;
            for (int tx = 0; tx < 100; tx++)
            {
                x.Begin(x.A);
                int n = 1 + r.Int(3);
                for (int i = 0; i < n; i++)
                {
                    int what = r.Int(10);
                    if (what == 0) { InsertNtds(x, next++); continue; }
                    if (what == 1) { if (x.Ids(t).Count > 200) x.Delete(x.A, t, Ctx.KeyI32(x.PickId(t, v => true))); continue; }
                    int dnt = x.PickId(t, v => true);
                    string key = Ctx.KeyI32(dnt);
                    List<object> ops = new List<object> { "cnt_col", Op.S(V.I32(r.Int(5))) };
                    foreach (string a in NtdsTagged.OrderBy(v => r.Next()).Take(r.Range(1, 5)).ToList())
                    {
                        bool present = x.Row(t, key).ContainsKey(a);
                        if (a[3] == 'b')
                        {
                            int cnt = x.GetMv(t, key, a).Count;
                            if (cnt > 0 && r.Pct(40)) { ops.Add(a); ops.Add(Op.MvDel(1 + r.Int(cnt))); }
                            else { ops.Add(a); ops.Add(Op.MvAdd(V.I32(r.Int(1 << 30)))); }
                        }
                        else if (present && r.Pct(35)) { ops.Add(a); ops.Add(Op.Null()); }
                        else { ops.Add(a); ops.Add(Op.S((byte[])NtdsValue(r, a, dnt, tx + 1))); }
                    }
                    x.Update(x.A, t, key, ops.ToArray());
                }
                x.Commit(x.A);
            }
            x.Phases.Add("work: 100 transactions of 1-3 operations (sparse tagged-attribute set/remove/MV changes, some inserts and deletes); then TerminateProcess");
        }

        // ============================================================ 15: fresh create

        static List<Tbl> FreshSchema()
        {
            List<Tbl> l = ItemsSchema();
            l.Add(new Tbl("Notes")
                .Add("Id", K.I32, K.Fixed | K.NotNull)
                .Add("Body", K.LText, K.Tagged, 0, 1200)
                .Index("PK_Notes", "+Id", K.IdxPrimary | K.IdxDisallowNull)
                .Keyed("Id", "PK_Notes"));
            return l;
        }

        static void FreshWork(Ctx x)
        {
            Tbl items = x.T("Items"), notes = x.T("Notes");
            for (int i = 1; i <= 300; i += 10)
            {
                x.Begin(x.A);
                for (int id = i; id < i + 10; id++) InsertItem(x, x.A, id);
                x.Insert(x.A, notes, "Id", V.I32(i), "Body", V.TU(V.LvText(i, 0, x.R.Range(100, 3000))));
                x.Commit(x.A);
            }
            for (int i = 0; i < 20; i++)
            {
                x.Begin(x.A);
                int id = x.PickId(items, v => true);
                x.Update(x.A, items, Ctx.KeyI32(id), "Qty", Op.S(V.I32(-i)), "Comment", Op.Null());
                x.Delete(x.A, items, Ctx.KeyI32(x.PickId(items, v => v != id)));
                x.Commit(x.A);
            }
            x.Phases.Add("work: create database and tables, insert 300 Items and 30 Notes, 20 transactions with an update and a delete; then TerminateProcess (large cache, default checkpoint depth)");
        }
    }

    // ---------------------------------------------------------------- program

    static class Program
    {
        static int Main(string[] args)
        {
            try
            {
                int priv = Priv.Remove("SeManageVolumePrivilege");
                if (priv != 0 && priv != 1300) Console.Error.WriteLine("warning: could not remove SeManageVolumePrivilege: " + priv);
                if (args.Length >= 1 && args[0] == "list")
                {
                    foreach (Scen s in Scenarios.All())
                        Console.WriteLine(s.C.Name + "\t" + s.C.Page + "\t" + s.C.Base + "\t" + s.C.Db + "\t" + s.C.LogKB + "\t" + s.C.End);
                    return 0;
                }
                if (args.Length >= 4 && args[0] == "run") return Run(args);
                if (args.Length >= 5 && args[0] == "dump") return Dump(args);
                Console.Error.WriteLine("usage: EseReplayGen list | run <scenario> <dirty-dir> <meta-dir> [efv] | dump <scenario> <db> <out.jsonl> <work-dir>");
                return 2;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("ERROR: " + e);
                return 1;
            }
        }

        static Scen Find(string name)
        {
            foreach (Scen s in Scenarios.All()) if (s.C.Name == name) return s;
            throw new Exception("unknown scenario " + name);
        }

        static void SetGlobals(Cfg c)
        {
            Ctx.SetP(IntPtr.Zero, 64, c.Page, null);        // JET_paramDatabasePageSize
            Ctx.SetP(IntPtr.Zero, 60, 16, null);            // JET_paramCacheSizeMin (pages)
            Ctx.SetP(IntPtr.Zero, 23, c.CacheMax, null);    // JET_paramCacheSizeMax (pages)
        }

        static int Run(string[] args)
        {
            Scen sc = Find(args[1]);
            Cfg c = sc.C;
            if (args.Length >= 5) c.Efv = int.Parse(args[4], CultureInfo.InvariantCulture);
            Ctx x = new Ctx();
            x.C = c;
            x.Dir = Path.GetFullPath(args[2]);
            x.MetaDir = Path.GetFullPath(args[3]);
            Directory.CreateDirectory(x.Dir);
            Directory.CreateDirectory(x.MetaDir);
            x.DbPath = Path.Combine(x.Dir, c.Db);
            x.R = new Rng(c.Seed);
            x.Schema = sc.Schema();
            SetGlobals(c);

            x.OpenInstance(c.Name);
            x.A = x.OpenSession("A", true, true);
            x.CreateSchema(x.A);
            sc.Setup(x);
            if (c.TwoPhase)
            {
                x.CloseSession(x.A);
                Ctx.Chk(N.JetTerm2(x.Inst, 1 /*JET_bitTermComplete*/), "JetTerm2 (end of setup)");
                x.Notes.Add("Setup phase ended with a clean JetTerm; log files of that phase are kept (circular logging off).");
                x.OpenInstance(c.Name + "-work");
                IntPtr sid;
                Ctx.Chk(N.JetBeginSessionW(x.Inst, out sid, null, null), "JetBeginSession");
                Ctx.Chk(N.JetAttachDatabase2W(sid, x.DbPath, 0, 0), "JetAttachDatabase2");
                Ctx.Chk(N.JetEndSession(sid, 0), "JetEndSession");
                x.A = x.OpenSession("A", true, false);
            }
            x.LoadColumnIds(x.A);
            x.B = x.OpenSession("B", false, false);
            sc.Work(x);

            string end = c.End;
            if (end == "clean")
            {
                x.CloseSession(x.B);
                x.CloseSession(x.A);
                Ctx.Chk(N.JetTerm2(x.Inst, 1), "JetTerm2");
                x.Phases.Add("end: JetTerm2(JET_bitTermComplete), database detached in Clean Shutdown state");
            }
            else if (end == "quiesce-kill")
            {
                Ctx.Chk(N.JetStopServiceInstance2(x.Inst, 0x4 /*JET_bitStopServiceQuiesceCaches*/), "JetStopServiceInstance2");
                Thread.Sleep(10000);
                x.Phases.Add("end: JetStopServiceInstance2(JET_bitStopServiceQuiesceCaches), 10 s wait, then TerminateProcess");
            }
            WriteMeta(x, sc);
            Console.WriteLine("scenario " + c.Name + " done; ending with " + end);
            Console.Out.Flush();
            if (end != "clean")
            {
                Process.GetCurrentProcess().Kill();
                Thread.Sleep(Timeout.Infinite);
            }
            return 0;
        }

        static string JArr(IEnumerable<string> items) { return "[" + string.Join(",", items.ToArray()) + "]"; }

        static string JMap(IDictionary<string, int> d)
        {
            return "{" + string.Join(",", d.Select(kv => J.Str(kv.Key) + ":" + kv.Value).ToArray()) + "}";
        }

        static void WriteMeta(Ctx x, Scen sc)
        {
            Cfg c = x.C;
            List<string> dump = x.ModelDump();
            File.WriteAllText(Path.Combine(x.MetaDir, "expected-dump.jsonl"), string.Join("\n", dump.ToArray()) + "\n", new UTF8Encoding(false));
            StringBuilder sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("\"scenario\":").Append(J.Str(c.Name)).Append(",\n");
            sb.Append("\"description\":").Append(J.Str(c.Desc)).Append(",\n");
            sb.Append("\"covers\":").Append(JArr(c.Covers.Select(J.Str))).Append(",\n");
            sb.Append("\"page_size\":").Append(c.Page).Append(",\n");
            sb.Append("\"base_name\":").Append(J.Str(c.Base)).Append(",\n");
            sb.Append("\"database\":").Append(J.Str(c.Db)).Append(",\n");
            sb.Append("\"log_file_size_kb\":").Append(c.LogKB).Append(",\n");
            sb.Append("\"cache_size_max_pages\":").Append(c.CacheMax).Append(",\n");
            sb.Append("\"checkpoint_depth_max_bytes\":").Append(c.CkptDepth).Append(",\n");
            sb.Append("\"engine_format_version_requested\":").Append(c.Efv == 0 ? "null" : c.Efv.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("\"two_phase\":").Append(c.TwoPhase ? "true" : "false").Append(",\n");
            sb.Append("\"end\":").Append(J.Str(c.End)).Append(",\n");
            sb.Append("\"seed\":").Append(c.Seed).Append(",\n");
            sb.Append("\"phases\":").Append(JArr(x.Phases.Select(J.Str))).Append(",\n");
            List<string> tabs = new List<string>();
            foreach (Tbl t in x.Schema)
            {
                List<string> cols = new List<string>();
                foreach (Col col in t.Cols)
                    cols.Add("{\"name\":" + J.Str(col.Name) + ",\"coltyp\":" + col.Type + ",\"type\":" + J.Str(K.TypeName(col.Type)) +
                             ",\"grbit\":" + col.Grbit + ",\"cb_max\":" + col.CbMax + ",\"cp\":" + col.Cp +
                             (col.Def != null ? ",\"default\":" + J.Val(col, col.Def) : "") + ",\"columnid\":" + col.Id + "}");
                List<string> idx = new List<string>();
                foreach (Idx i in t.Idxs)
                    idx.Add("{\"name\":" + J.Str(i.Name) + ",\"key\":" + J.Str(i.Key) + ",\"grbit\":" + i.Grbit + "}");
                tabs.Add("{\"name\":" + J.Str(t.Name) + ",\"key_column\":" + J.Str(t.KeyCol) + ",\"columns\":" + JArr(cols) + ",\"indexes\":" + JArr(idx) + "}");
            }
            sb.Append("\"schema\":").Append(JArr(tabs)).Append(",\n");
            sb.Append("\"transactions\":{\"committed_level0\":").Append(x.TxCommitted)
              .Append(",\"rolled_back_level0\":").Append(x.TxRolledBack)
              .Append(",\"inner_committed\":").Append(x.TxInnerCommitted)
              .Append(",\"inner_rolled_back\":").Append(x.TxInnerRolledBack)
              .Append(",\"open_at_end\":").Append((x.A != null && x.A.Level > 0 ? 1 : 0) + (x.B != null && x.B.Level > 0 ? 1 : 0)).Append("},\n");
            sb.Append("\"operations_executed\":").Append(JMap(x.Exec)).Append(",\n");
            sb.Append("\"operations_committed\":").Append(JMap(x.M.Ops)).Append(",\n");
            SortedDictionary<string, int> rows = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (Tbl t in x.Schema) rows[t.Name] = x.M.Tab(t.Name).Count;
            sb.Append("\"expected_rows\":").Append(JMap(rows)).Append(",\n");
            sb.Append("\"uncommitted\":").Append(JArr(x.Uncommitted)).Append(",\n");
            foreach (string e in x.ExtraJson) sb.Append(e).Append(",\n");
            sb.Append("\"notes\":").Append(JArr(x.Notes.Select(J.Str))).Append("\n");
            sb.Append("}\n");
            File.WriteAllText(Path.Combine(x.MetaDir, "workload.json"), sb.ToString(), new UTF8Encoding(false));
        }

        // Dump a (clean) database read-only in the canonical row format, using the scenario's schema.
        static int Dump(string[] args)
        {
            Scen sc = Find(args[1]);
            Cfg c = sc.C;
            Ctx x = new Ctx();
            x.C = c;
            x.Schema = sc.Schema();
            string db = Path.GetFullPath(args[2]);
            string work = Path.GetFullPath(args[4]).TrimEnd('\\') + "\\";
            Directory.CreateDirectory(work);
            SetGlobals(c);
            IntPtr inst;
            Ctx.Chk(N.JetCreateInstance2W(out inst, "dump", "dump", 0), "JetCreateInstance2");
            Ctx.SetP(inst, 0, 0, work);
            Ctx.SetP(inst, 2, 0, work);
            Ctx.SetP(inst, 1, 0, work + "tmp\\");
            Ctx.SetP(inst, 3, 0, "dmp");
            Ctx.SetP(inst, 34, 0, "Off");
            Ctx.SetP(inst, 50, 1, null);
            Ctx.SetP(inst, 10, 0, null);
            Ctx.Chk(N.JetInit(ref inst), "JetInit");
            IntPtr ses;
            Ctx.Chk(N.JetBeginSessionW(inst, out ses, null, null), "JetBeginSession");
            Ctx.Chk(N.JetAttachDatabase2W(ses, db, 0, 1 /*JET_bitDbReadOnly*/), "JetAttachDatabase2(read-only)");
            uint dbid;
            Ctx.Chk(N.JetOpenDatabaseW(ses, db, null, out dbid, 1), "JetOpenDatabase(read-only)");
            List<string> lines = new List<string>();
            foreach (Tbl t in x.Schema)
            {
                IntPtr tid;
                Ctx.Chk(N.JetOpenTableW(ses, dbid, t.Name, IntPtr.Zero, 0, 4 /*JET_bitTableReadOnly*/, out tid), "JetOpenTable " + t.Name);
                foreach (Col col in t.Cols)
                {
                    JET_COLUMNDEF def = new JET_COLUMNDEF();
                    uint cb = (uint)Marshal.SizeOf(typeof(JET_COLUMNDEF));
                    def.cbStruct = cb;
                    Ctx.Chk(N.JetGetTableColumnInfoW(ses, tid, col.Name, ref def, cb, 0), "JetGetTableColumnInfo " + col.Name);
                    col.Id = def.columnid;
                }
                Ctx.Chk(N.JetSetCurrentIndex2W(ses, tid, null, 0), "JetSetCurrentIndex2(clustered)");
                int err = N.JetMove(ses, tid, int.MinValue /*JET_MoveFirst*/, 0);
                while (err >= 0)
                {
                    Dictionary<string, object> row = new Dictionary<string, object>();
                    foreach (Col col in t.Cols)
                    {
                        List<byte[]> vals = RetrieveAll(ses, tid, col);
                        if (vals.Count == 0) continue;
                        if (col.MV) row[col.Name] = vals; else row[col.Name] = vals[0];
                    }
                    lines.Add(J.Row(t, row));
                    err = N.JetMove(ses, tid, 1, 0);
                }
                if (err != K.ErrNoCurrentRecord) Ctx.Chk(err, "JetMove");
                Ctx.Chk(N.JetCloseTable(ses, tid), "JetCloseTable");
            }
            Ctx.Chk(N.JetCloseDatabase(ses, dbid, 0), "JetCloseDatabase");
            Ctx.Chk(N.JetDetachDatabaseW(ses, db), "JetDetachDatabase");
            Ctx.Chk(N.JetEndSession(ses, 0), "JetEndSession");
            Ctx.Chk(N.JetTerm2(inst, 1), "JetTerm2");
            File.WriteAllText(args[3], string.Join("\n", lines.ToArray()) + "\n", new UTF8Encoding(false));
            Console.WriteLine("dumped " + lines.Count + " rows");
            return 0;
        }

        static List<byte[]> RetrieveAll(IntPtr ses, IntPtr tid, Col col)
        {
            List<byte[]> res = new List<byte[]>();
            for (uint itag = 1; ; itag++)
            {
                byte[] buf = new byte[65536];
                uint act;
                JET_RETINFO ri = new JET_RETINFO();
                ri.cbStruct = (uint)Marshal.SizeOf(typeof(JET_RETINFO));
                ri.itagSequence = itag;
                int e = N.JetRetrieveColumn(ses, tid, col.Id, buf, (uint)buf.Length, out act, 0, ref ri);
                if (e == K.WrnColumnNull) break;
                if (e == K.WrnBufferTruncated)
                {
                    buf = new byte[act];
                    ri = new JET_RETINFO();
                    ri.cbStruct = (uint)Marshal.SizeOf(typeof(JET_RETINFO));
                    ri.itagSequence = itag;
                    e = N.JetRetrieveColumn(ses, tid, col.Id, buf, (uint)buf.Length, out act, 0, ref ri);
                }
                Ctx.Chk(e, "JetRetrieveColumn " + col.Name);
                if (e != 0) throw new Exception("unexpected warning " + e + " retrieving " + col.Name);
                byte[] v = new byte[act];
                Array.Copy(buf, v, (int)act);
                res.Add(v);
                if (!col.MV) break;
            }
            return res;
        }
    }
}
