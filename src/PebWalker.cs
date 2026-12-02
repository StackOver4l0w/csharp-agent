using System;
using System.Runtime.InteropServices;
using System.Diagnostics;

namespace CSharpAgent
{
    internal class PebWalker
    {
        // Resolved once per process: ntdll is found through Process.Modules because the PEB
        // is not known yet, and the query function through ntdll's export table.
        private static IntPtr cachedNtdllBase;
        private static QueryProcessInfoDelegate cachedQueryProcessInfo;

        // 0x55D5760E = HashString("NtQueryInformationProcess")
        private const uint HashQueryProcessInfo = 0x55D5760Eu;
        private const int ProcessBasicInfoClass = 0;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int QueryProcessInfoDelegate(IntPtr process, int infoClass,
            ref ProcessBasicInfo info, uint infoLength, out uint returnLength);

        // PROCESS_BASIC_INFORMATION in full: its size is passed to the query; only PebAddress is read.
        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessBasicInfo
        {
            public int ExitStatus;
            public IntPtr PebAddress;
            public IntPtr AffinityMask;
            public int BasePriority;
            public IntPtr ProcessId;
            public IntPtr ParentProcessId;
        }

        public static IntPtr IntPtrAdd(IntPtr p0, int p1)
        {
            return new IntPtr((IntPtr.Size == 8 ? p0.ToInt64() : p0.ToInt32()) + p1);
        }

        public static TDelegate ResolveDelegate<TDelegate>(string moduleName, string exportName) where TDelegate : class
        {
            IntPtr moduleHandle = ResolveModuleFromPeb(moduleName);

            if (moduleHandle == IntPtr.Zero)
                return null;

            IntPtr ptrExport = ResolveExportByHash(moduleHandle, HashString(exportName));
            if (ptrExport == IntPtr.Zero)
                return null;

            return Marshal.GetDelegateForFunctionPointer(ptrExport, typeof(TDelegate)) as TDelegate;
        }

        public static IntPtr ResolveFromModuleByHash(string moduleName, ulong exportHash)
        {
            IntPtr moduleBase = ResolveModuleFromPeb(moduleName);
            return ResolveExportByHash(moduleBase, exportHash);
        }

        private static IntPtr NtdllBase()
        {
            if (cachedNtdllBase != IntPtr.Zero) return cachedNtdllBase;
            try
            {
                using (var process = Process.GetCurrentProcess())
                    foreach (ProcessModule module in process.Modules)
                        if (string.Equals(module.ModuleName, "ntdll.dll", StringComparison.OrdinalIgnoreCase))
                        {
                            cachedNtdllBase = module.BaseAddress;
                            break;
                        }
            }
            catch { }
            return cachedNtdllBase;
        }

        private static QueryProcessInfoDelegate QueryProcessInfo()
        {
            if (cachedQueryProcessInfo != null) return cachedQueryProcessInfo;
            var ntdll = NtdllBase();
            if (ntdll == IntPtr.Zero) return null;
            var ptr = ResolveExportByHash(ntdll, HashQueryProcessInfo);
            if (ptr == IntPtr.Zero) return null;
            cachedQueryProcessInfo = (QueryProcessInfoDelegate)Marshal.GetDelegateForFunctionPointer(
                ptr, typeof(QueryProcessInfoDelegate));
            return cachedQueryProcessInfo;
        }

        // Asked from the system rather than read through a code stub, so no executable
        // memory is needed to reach the loader's module list. Zero when the query fails.
        public static IntPtr GetPebAddress()
        {
            var query = QueryProcessInfo();
            if (query == null) return IntPtr.Zero;
            var info = new ProcessBasicInfo();
            uint returnLength;
            var status = query(new IntPtr(-1), ProcessBasicInfoClass, ref info,
                (uint)Marshal.SizeOf(typeof(ProcessBasicInfo)), out returnLength);
            return status == 0 ? info.PebAddress : IntPtr.Zero;
        }

        public static IntPtr ResolveModuleFromPeb(string moduleName)
        {
            IntPtr pebAddress = GetPebAddress();
            if (pebAddress == IntPtr.Zero)
                return IntPtr.Zero;
            int ldrOffset = IntPtr.Size == 8 ? 0x18 : 0x0C;
            IntPtr ldrPtr = Marshal.ReadIntPtr(IntPtrAdd(pebAddress, ldrOffset));
            if (ldrPtr == IntPtr.Zero) return IntPtr.Zero;

            int memOrderOffset = IntPtr.Size == 8 ? 0x20 : 0x14;
            IntPtr listHead = IntPtrAdd(ldrPtr, memOrderOffset);
            IntPtr listCurrent = Marshal.ReadIntPtr(listHead);

            while (listCurrent != listHead && listCurrent != IntPtr.Zero)
            {
                int inMemoryOrderLinksOffset = IntPtr.Size == 8 ? 0x10 : 0x08;
                IntPtr entryBase = IntPtrAdd(listCurrent, -inMemoryOrderLinksOffset);

                int dllBaseOffset = IntPtr.Size == 8 ? 0x30 : 0x18;
                IntPtr dllBase = Marshal.ReadIntPtr(IntPtrAdd(entryBase, dllBaseOffset));
                int lengthOffset = IntPtr.Size == 8 ? 0x58 : 0x2C;
                ushort nameLen = (ushort)Marshal.ReadInt16(IntPtrAdd(entryBase, lengthOffset));

                int bufferOffset = IntPtr.Size == 8 ? 0x60 : 0x30;
                IntPtr pwszBuffer = Marshal.ReadIntPtr(IntPtrAdd(entryBase, bufferOffset));

                if (pwszBuffer != IntPtr.Zero)
                {
                    string curModuleName = Marshal.PtrToStringUni(pwszBuffer, nameLen / 2);
                    if (!string.IsNullOrEmpty(curModuleName) && curModuleName.Equals(moduleName, StringComparison.OrdinalIgnoreCase))
                    {
                        return dllBase;
                    }
                }
                listCurrent = Marshal.ReadIntPtr(listCurrent);
            }

            return IntPtr.Zero;
        }

        public static IntPtr ResolveExportByHash(IntPtr moduleBase, ulong targetHash)
        {
            if (moduleBase == IntPtr.Zero)
                return IntPtr.Zero;

            ushort e_magic = (ushort)Marshal.ReadInt16(moduleBase);
            if (e_magic != 0x5A4D)
                return IntPtr.Zero;

            int e_lfanew = Marshal.ReadInt32(IntPtrAdd(moduleBase, 0x3C));
            IntPtr ntHeaders = IntPtrAdd(moduleBase, e_lfanew);

            uint ntSignature = (uint)Marshal.ReadInt32(ntHeaders);
            if (ntSignature != 0x00004550) // IMAGE_NT_SIGNATURE
                return IntPtr.Zero;

            IntPtr optionalHeader = IntPtrAdd(ntHeaders, 24);
            ushort optionalMagic = (ushort)Marshal.ReadInt16(optionalHeader);

            uint exportRva = 0;
            uint exportSize = 0;

            if (optionalMagic == 0x10b) // IMAGE_NT_OPTIONAL_HDR32_MAGIC
            {
                int exportDirEntryOffset = 0x60;
                exportRva = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset));
                exportSize = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset + 4));
            }
            else if (optionalMagic == 0x20b) // IMAGE_NT_OPTIONAL_HDR64_MAGIC
            {
                int exportDirEntryOffset = 0x70;
                exportRva = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset));
                exportSize = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset + 4));
            }
            else
            {
                return IntPtr.Zero;
            }

            if (exportRva == 0)
                return IntPtr.Zero;

            IntPtr exportDir = IntPtrAdd(moduleBase, (int)exportRva);

            uint numberOfFunctions = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x14));
            uint numberOfNames = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x18));
            uint addressOfFunctionsRva = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x1C));
            uint addressOfNamesRva = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x20));
            uint addressOfOrdinalsRva = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x24));

            IntPtr functions = IntPtrAdd(moduleBase, (int)addressOfFunctionsRva);
            IntPtr names = IntPtrAdd(moduleBase, (int)addressOfNamesRva);
            IntPtr ordinals = IntPtrAdd(moduleBase, (int)addressOfOrdinalsRva);

            for (uint i = 0; i < numberOfNames; i++)
            {
                uint nameRva = (uint)Marshal.ReadInt32(IntPtrAdd(names, (int)(i * 4)));
                string funcName = Marshal.PtrToStringAnsi(IntPtrAdd(moduleBase, (int)nameRva));

                if (!string.IsNullOrEmpty(funcName) && HashString(funcName) == targetHash)
                {
                    ushort ordinal = (ushort)Marshal.ReadInt16(IntPtrAdd(ordinals, (int)(i * 2)));
                    if (ordinal >= numberOfFunctions)
                        return IntPtr.Zero;

                    uint functionRva = (uint)Marshal.ReadInt32(IntPtrAdd(functions, ordinal * 4));

                    if (functionRva >= exportRva && functionRva < exportRva + exportSize)
                        return IntPtr.Zero;

                    return IntPtrAdd(moduleBase, (int)functionRva);
                }
            }

            return IntPtr.Zero;
        }

        public static uint HashString(string str)
        {
            uint hash = 77777;
            foreach (char c in str)
            {
                char uc = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
                hash = ((hash << 5) + hash) + uc;
            }
            return hash;
        }
    }
}
