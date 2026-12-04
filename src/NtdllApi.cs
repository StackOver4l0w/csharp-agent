using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class NtdllApi
    {
        // HashString() of each export; no export name is left as a string literal.
        private const uint HashQueryOsVersion = 0x0487A329u;  // RtlGetVersion
        private const uint HashQuerySystemInfo = 0x6A9377F4u;  // NtQuerySystemInformation
        private const uint HashAllocateMemory = 0x06824E38u;  // NtAllocateVirtualMemory

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int RtlGetVersionDelegate(ref OSVERSIONINFOW versionInfo);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtQuerySystemInformationDelegate(int systemInformationClass, IntPtr systemInformation, uint systemInformationLength, out uint returnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtAllocateVirtualMemoryDelegate(IntPtr processHandle, ref IntPtr baseAddress, IntPtr zeroBits, ref UIntPtr regionSize, uint allocationType, uint protect);
        

        public RtlGetVersionDelegate RtlGetVersion;
        public NtQuerySystemInformationDelegate NtQuerySystemInformation;
        public NtAllocateVirtualMemoryDelegate NtAllocateVirtualMemory;

        public IntPtr ModuleHandle;
        private static NtdllApi _cached;

        private NtdllApi(
            IntPtr moduleHandle,
            RtlGetVersionDelegate rtlGetVersion,
            NtQuerySystemInformationDelegate ntQuerySystemInformation,
            NtAllocateVirtualMemoryDelegate ntAllocateVirtualMemory)
        {
            ModuleHandle = moduleHandle;
            RtlGetVersion = rtlGetVersion;
            NtQuerySystemInformation = ntQuerySystemInformation;
            NtAllocateVirtualMemory = ntAllocateVirtualMemory;
        }

        public static bool TryCreateNtdll(out NtdllApi instance)
        {
            if (_cached != null)
            {
                instance = _cached;
                return true;
            }
            instance = null;

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("ntdll.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;

            IntPtr ptrQueryOsVersion = PebWalker.ResolveExportByHash(moduleHandle, HashQueryOsVersion);
            IntPtr ptrQuerySystemInfo = PebWalker.ResolveExportByHash(moduleHandle, HashQuerySystemInfo);
            IntPtr ptrAllocateMemory = PebWalker.ResolveExportByHash(moduleHandle, HashAllocateMemory);
            if (ptrQueryOsVersion == IntPtr.Zero || ptrQuerySystemInfo == IntPtr.Zero || ptrAllocateMemory == IntPtr.Zero)
                return false;

            var rtlGetVersion = (RtlGetVersionDelegate)Marshal.GetDelegateForFunctionPointer(ptrQueryOsVersion, typeof(RtlGetVersionDelegate));
            var ntQuerySystemInformation = (NtQuerySystemInformationDelegate)Marshal.GetDelegateForFunctionPointer(ptrQuerySystemInfo, typeof(NtQuerySystemInformationDelegate));
            var ntAllocateVirtualMemory = (NtAllocateVirtualMemoryDelegate)Marshal.GetDelegateForFunctionPointer(ptrAllocateMemory, typeof(NtAllocateVirtualMemoryDelegate));

            _cached = new NtdllApi(
                moduleHandle,
                rtlGetVersion,
                ntQuerySystemInformation,
                ntAllocateVirtualMemory
            );

            instance = _cached;
            return true;
        }
    }
}
