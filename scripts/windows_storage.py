"""Read file allocation and backing volume identity from the Windows host."""
import ctypes
import os


def allocated(path):
    if os.name != "nt":
        return path.stat().st_size
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    function = kernel.GetCompressedFileSizeW
    function.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    function.restype = ctypes.c_uint32
    high = ctypes.c_uint32()
    ctypes.set_last_error(0)
    low = function(str(path), ctypes.byref(high))
    if low == 0xffffffff and ctypes.get_last_error():
        raise ctypes.WinError(ctypes.get_last_error())
    return (high.value << 32) + low


def volume_id(path):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    value = str(path)
    for function in (kernel.GetVolumePathNameW, kernel.GetVolumeNameForVolumeMountPointW):
        function.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        function.restype = ctypes.c_int
        buffer = ctypes.create_unicode_buffer(32768)
        if not function(value, buffer, len(buffer)):
            raise ctypes.WinError(ctypes.get_last_error())
        value = buffer.value
    return value.casefold()
