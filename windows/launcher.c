/* NetWatch.exe: opens the NetWatch that is built inside Ubuntu (WSL) without
 * showing a terminal. It holds no scanner or sniffer code of its own.
 *
 * Build in an MSYS2 UCRT64 shell, from this folder:
 *   windres launcher.rc -O coff -o launcher.o
 *   gcc -std=c11 -O2 -s -municode -mwindows -static launcher.c launcher.o -o ../NetWatch.exe */
#include <windows.h>
#include <stdio.h>

#define APP_PATH "netwatch-build/netwatch" /* below the Ubuntu home folder */
#define NOT_FOUND 127                      /* what the shell returns for a missing program */

static int fail(const wchar_t *text)
{
    MessageBoxW(NULL, text, L"NetWatch", MB_OK | MB_ICONERROR);
    return 1;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR args, int show)
{
    (void)instance, (void)previous, (void)args, (void)show;

    /* The full path, so that a wsl.exe next to this file is never run instead. */
    wchar_t wsl[MAX_PATH];
    UINT length = GetSystemDirectoryW(wsl, MAX_PATH);
    if (length == 0 || length + 9 >= MAX_PATH)
        return fail(L"Could not find the Windows system folder.");
    wcscat(wsl, L"\\wsl.exe");

    wchar_t command[] = L"wsl.exe -d Ubuntu --cd ~ -- ./" APP_PATH;
    STARTUPINFOW startup = {.cb = sizeof startup};
    PROCESS_INFORMATION process;
    if (!CreateProcessW(wsl, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &startup,
                        &process))
        return fail(L"Could not start WSL. NetWatch needs WSL with Ubuntu installed.");
    CloseHandle(process.hThread);

    /* Stay until the window closes, to be able to report a failed start. */
    DWORD code = 1;
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hProcess);
    if (code == 0)
        return 0;

    wchar_t message[256];
    if (code == NOT_FOUND)
        return fail(L"NetWatch is not built in Ubuntu yet. It should be at ~/" APP_PATH L".");
    swprintf(message, 256, L"NetWatch closed with an error (code %ld).", (long)code);
    return fail(message);
}
