using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class AdvApi
    {
        // HashString() of the export; its name is not left as a string literal.
        private const uint HashQueryRegistryValue = 0x13721AC3u;  // RegGetValueW

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int RegGetValueDelegate(IntPtr hkey, string lpSubKey, string lpValue, uint dwFlags, out uint pdwType, byte[] pvData, ref uint pcbData);

        public RegGetValueDelegate RegGetValueW; 
        public IntPtr ModuleHandle;

        private static AdvApi _cachedInstance;

        private AdvApi(IntPtr moduleHandle, RegGetValueDelegate regGetValue){
            ModuleHandle = moduleHandle;
            RegGetValueW = regGetValue;
        }

        public static bool TryCreateAdvApi(out AdvApi instance)
        {
            instance = null;
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("advapi32.dll");

            if (moduleHandle == IntPtr.Zero)
            {
                Kernel32 kernel32 = null;
                if (Kernel32.TryCreateKernel32(out kernel32) && kernel32 != null)
                {
                    moduleHandle = kernel32.LoadLibraryW("advapi32.dll");
                }
            }

            IntPtr ptrQueryRegistryValue = PebWalker.ResolveExportByHash(moduleHandle, HashQueryRegistryValue);
            if (ptrQueryRegistryValue == IntPtr.Zero)
                return false;
            var regGetValue = (RegGetValueDelegate)Marshal.GetDelegateForFunctionPointer(ptrQueryRegistryValue, typeof(RegGetValueDelegate));

            _cachedInstance = new AdvApi(moduleHandle, regGetValue);
            instance = _cachedInstance;
            return true;
        }
    }
}
