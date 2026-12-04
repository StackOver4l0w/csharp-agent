using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class Kernel32
    {
        // HashString() of each export; no export name is left as a string literal.
        private const uint HashReadFirmwareTable = 0x976BBC1Bu;  // GetSystemFirmwareTable
        private const uint HashLoadModule = 0xA73ADCBDu;  // LoadLibraryW
        private const uint HashQueryNativeSystemInfo = 0x68DB9E09u;  // GetNativeSystemInfo
        private const uint HashSyncCodeCache = 0x1B3891E9u;  // FlushInstructionCache
        private const uint HashChangeMemoryProtection = 0xB4295FD9u;  // VirtualProtect

        public delegate uint GetSystemFirmwareTableDelegate(uint firmwareTableProviderSignature, uint firmwareTableID, byte[] firmwareTableBuffer, uint size);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate IntPtr LoadLibraryWDelegate(string lpLibFileName);
        public delegate void GetNativeSystemInfoDelegate(ref SYSTEM_INFO lpSystemInfo);
        public delegate bool FlushInstructionCacheDelegate(IntPtr hProcess, IntPtr lpBaseAddress, UIntPtr dwSize);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, SetLastError = true)]
        public delegate bool VirtualProtectDelegate(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

        // Read-only fields ensure immutability and prevent accidental overwriting
        public readonly GetSystemFirmwareTableDelegate GetSystemFirmwareTable;
        public readonly LoadLibraryWDelegate LoadLibraryW;
        public readonly GetNativeSystemInfoDelegate GetNativeSystemInfo;
        public readonly FlushInstructionCacheDelegate FlushInstructionCache;
        public readonly VirtualProtectDelegate VirtualProtect;
        public readonly IntPtr ModuleHandle;

        private static Kernel32 cachedKernel;

        private Kernel32(
            IntPtr moduleHandle,
            GetSystemFirmwareTableDelegate getSystemFirmwareTable,
            LoadLibraryWDelegate loadLibraryW,
            GetNativeSystemInfoDelegate getNativeSystemInfo,
            FlushInstructionCacheDelegate flushInstructionCache,
            VirtualProtectDelegate virtualProtect)
        {
            ModuleHandle = moduleHandle;
            GetSystemFirmwareTable = getSystemFirmwareTable;
            LoadLibraryW = loadLibraryW;
            GetNativeSystemInfo = getNativeSystemInfo;
            FlushInstructionCache = flushInstructionCache;
            VirtualProtect = virtualProtect;
        }

        public static bool TryCreateKernel32(out Kernel32 instance)
        {
            if (cachedKernel != null)
            {
                instance = cachedKernel;
                return true;
            }

            instance = null;

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("kernel32.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;
            IntPtr ptrReadFirmwareTable = PebWalker.ResolveExportByHash(moduleHandle, HashReadFirmwareTable);
            IntPtr ptrLoadModule = PebWalker.ResolveExportByHash(moduleHandle, HashLoadModule);
            IntPtr ptrQueryNativeSystemInfo = PebWalker.ResolveExportByHash(moduleHandle, HashQueryNativeSystemInfo);
            IntPtr ptrSyncCodeCache = PebWalker.ResolveExportByHash(moduleHandle, HashSyncCodeCache);
            IntPtr ptrChangeMemoryProtection = PebWalker.ResolveExportByHash(moduleHandle, HashChangeMemoryProtection);
            if (ptrReadFirmwareTable == IntPtr.Zero || ptrLoadModule == IntPtr.Zero ||
                ptrQueryNativeSystemInfo == IntPtr.Zero || ptrSyncCodeCache == IntPtr.Zero ||
                ptrChangeMemoryProtection == IntPtr.Zero)
                return false;

            var getSystemFirmwareTable = (GetSystemFirmwareTableDelegate)Marshal.GetDelegateForFunctionPointer(ptrReadFirmwareTable, typeof(GetSystemFirmwareTableDelegate));
            var loadLibraryW = (LoadLibraryWDelegate)Marshal.GetDelegateForFunctionPointer(ptrLoadModule, typeof(LoadLibraryWDelegate));
            var getNativeSystemInfo = (GetNativeSystemInfoDelegate)Marshal.GetDelegateForFunctionPointer(ptrQueryNativeSystemInfo, typeof(GetNativeSystemInfoDelegate));
            var flushInstructionCache = (FlushInstructionCacheDelegate)Marshal.GetDelegateForFunctionPointer(ptrSyncCodeCache, typeof(FlushInstructionCacheDelegate));
            var virtualProtect = (VirtualProtectDelegate)Marshal.GetDelegateForFunctionPointer(ptrChangeMemoryProtection, typeof(VirtualProtectDelegate));

            cachedKernel = new Kernel32(
                moduleHandle,
                getSystemFirmwareTable,
                loadLibraryW,
                getNativeSystemInfo,
                flushInstructionCache,
                virtualProtect
            );

            instance = cachedKernel;
            return true;
        }
    }
}
