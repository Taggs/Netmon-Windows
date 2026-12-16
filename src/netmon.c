/*
 * netmon.c - tiny Windows 11 taskbar network traffic overlay.
 *
 *  - Overlay docked on the taskbar (left of the tray): two rate readouts + 60 s graph.
 *  - Samples the default-route interface (GetBestInterfaceEx) once per second.
 *  - Left-click: sortable / searchable connection list (TCP+UDP, v4+v6).
 *  - Left-drag: move along the taskbar (position persisted).
 *  - Right-click: interface info, Resource Monitor (Network tab), autostart, exit.
 *
 * Efficiency notes:
 *  - One thread, one 1 Hz coalescable timer; no polling loops.
 *  - Fixed 60-sample ring buffers; one persistent DIB for the overlay.
 *  - Popup data (rows, tables, process names) exists only while the popup is open.
 *  - EcoQoS (efficiency mode) + below-normal priority.
 *
 * Build (MinGW): see Makefile.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000006
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <mstcpip.h>
#include <tlhelp32.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <windowsx.h>
#include <uxtheme.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ------------------------------------------------------------------ config */
#define HIST            60          /* seconds of history                    */
#define TICK_MS         1000
#define MIN_SCALE_BPS   100000.0f   /* graph floor: 100 Kbit/s               */
#define APP_KEY         L"Software\\NetMon"
#define RUN_KEY         L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_VALUE       L"NetMon"
#define COL_DOWN        RGB(0x3F, 0xB9, 0x50)   /* green  */
#define COL_UP          RGB(0xF0, 0x88, 0x3E)   /* orange */

enum { TID_TICK = 1, TID_POP_REFRESH = 2, TID_POP_FILTER = 3, TID_TRIM = 4 };
enum { WM_APP_NETCHANGE = WM_APP + 1 };
enum { IDM_RESMON = 100, IDM_AUTOSTART, IDM_RESETPOS, IDM_EXIT, IDM_IFINFO };
enum { IDC_SEARCH = 200, IDC_CONNONLY, IDC_AUTOREF, IDC_COUNT, IDC_LIST };

/* ------------------------------------------------------------------ state */
static HINSTANCE g_hinst;
static HWND      g_wnd;                 /* overlay          */
static HWND      g_pop;                 /* popup (or NULL)  */
static HWND      g_menuOwner;           /* hidden, activatable owner for the context menu */
static UINT      g_msgTaskbarCreated;

/* sampler */
static float     g_rx[HIST], g_tx[HIST]; /* bits/s, ring buffer   */
static int       g_head = -1;            /* newest index          */
static NET_IFINDEX g_if;
static BOOL      g_ifValid, g_haveBase;
static ULONG64   g_lastIn, g_lastOut;
static LARGE_INTEGER g_lastQpc, g_qpf;
static WCHAR     g_ifAlias[IF_MAX_STRING_SIZE + 1];
static WCHAR     g_ifDesc[IF_MAX_STRING_SIZE + 1];
static HANDLE    g_routeNotify;
static int       g_repickCountdown;

/* overlay geometry / rendering */
static RECT      g_trayRc;               /* last seen taskbar rect */
static UINT      g_dpi = 96;
static int       g_w, g_h;               /* overlay size (px)      */
static int       g_textW, g_graphW, g_pad, g_gap, g_arrowW, g_lineH;
static HDC       g_memDC, g_maskDC;
static HBITMAP   g_bmp, g_maskBmp, g_oldBmp, g_oldMask;
static DWORD    *g_px, *g_maskPx;        /* BGRA premultiplied / mask */
static HFONT     g_font;
static BOOL      g_light;                /* light taskbar theme    */
static BOOL      g_hidden;
static int       g_offsetRight96 = -1;   /* user offset (96-dpi units), -1 = auto */

/* drag */
static BOOL      g_down, g_dragging;
static POINT     g_downPt;
static int       g_downX;

/* ------------------------------------------------------------------ utils */
static int Sc(int v) { return MulDiv(v, (int)g_dpi, 96); }

static DWORD RegGetDword(LPCWSTR name, DWORD def)
{
    DWORD v, cb = sizeof v;
    if (RegGetValueW(HKEY_CURRENT_USER, APP_KEY, name, RRF_RT_REG_DWORD, NULL, &v, &cb) == ERROR_SUCCESS)
        return v;
    return def;
}

static void RegSetDword(LPCWSTR name, DWORD v)
{
    RegSetKeyValueW(HKEY_CURRENT_USER, APP_KEY, name, REG_DWORD, &v, sizeof v);
}

static void TrimWorkingSet(void)
{
    /* Releases pages back to the OS; they fault back in on demand. */
    SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);
}

static void FormatRate(float bps, WCHAR *out, int cch)
{
    if (bps < 1e6f) {
        float k = bps / 1e3f;
        if (k < 10.f) _snwprintf(out, cch, L"%.1f Kbps", k);
        else          _snwprintf(out, cch, L"%.0f Kbps", k);
    } else if (bps < 1e9f) {
        float m = bps / 1e6f;
        if (m < 100.f) _snwprintf(out, cch, L"%.1f Mbps", m);
        else           _snwprintf(out, cch, L"%.0f Mbps", m);
    } else {
        _snwprintf(out, cch, L"%.2f Gbps", bps / 1e9f);
    }
    out[cch - 1] = 0;
}

/* ------------------------------------------------------------------ sampler */
static void CALLBACK RouteChangeCb(PVOID ctx, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE t)
{
    (void)ctx; (void)row; (void)t;
    /* Runs on a thread-pool thread: just poke the UI thread. */
    PostMessageW(g_wnd, WM_APP_NETCHANGE, 0, 0);
}

static void PickInterface(void)
{
    DWORD idx = 0;
    SOCKADDR_IN sa4;
    SOCKADDR_IN6 sa6;
    ZeroMemory(&sa4, sizeof sa4);
    sa4.sin_family = AF_INET;
    sa4.sin_addr.s_addr = 0x08080808;               /* 8.8.8.8 (no packets sent) */
    if (GetBestInterfaceEx((struct sockaddr *)&sa4, &idx) != NO_ERROR) {
        static const BYTE g6[16] = {0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88};
        ZeroMemory(&sa6, sizeof sa6);
        sa6.sin6_family = AF_INET6;
        memcpy(&sa6.sin6_addr, g6, 16);
        if (GetBestInterfaceEx((struct sockaddr *)&sa6, &idx) != NO_ERROR) {
            g_ifValid = FALSE;
            g_haveBase = FALSE;
            g_ifAlias[0] = g_ifDesc[0] = 0;
            return;
        }
    }
    if (!g_ifValid || idx != g_if) {
        MIB_IF_ROW2 row;
        ZeroMemory(&row, sizeof row);
        row.InterfaceIndex = idx;
        g_if = idx;
        g_ifValid = TRUE;
        g_haveBase = FALSE;                         /* counters differ per interface */
        if (GetIfEntry2(&row) == NO_ERROR) {
            lstrcpynW(g_ifAlias, row.Alias, ARRAYSIZE(g_ifAlias));
            lstrcpynW(g_ifDesc, row.Description, ARRAYSIZE(g_ifDesc));
        }
    }
}

static void PushSample(float rx, float tx)
{
    g_head = (g_head + 1) % HIST;
    g_rx[g_head] = rx;
    g_tx[g_head] = tx;
}

static void Sample(void)
{
    MIB_IF_ROW2 row;
    LARGE_INTEGER now;

    if (--g_repickCountdown <= 0) {                 /* safety net besides notifications */
        g_repickCountdown = 15;
        PickInterface();
    }
    if (!g_ifValid) { PushSample(0, 0); return; }

    ZeroMemory(&row, sizeof row);
    row.InterfaceIndex = g_if;
    if (GetIfEntry2(&row) != NO_ERROR) {
        g_haveBase = FALSE;
        PushSample(0, 0);
        PickInterface();
        return;
    }
    QueryPerformanceCounter(&now);
    if (g_haveBase) {
        double dt = (double)(now.QuadPart - g_lastQpc.QuadPart) / (double)g_qpf.QuadPart;
        if (dt > 0.05) {
            ULONG64 din  = row.InOctets  >= g_lastIn  ? row.InOctets  - g_lastIn  : 0;
            ULONG64 dout = row.OutOctets >= g_lastOut ? row.OutOctets - g_lastOut : 0;
            PushSample((float)(din * 8.0 / dt), (float)(dout * 8.0 / dt));
        }
    } else {
        PushSample(0, 0);                           /* keep the timeline moving */
    }
    g_lastIn = row.InOctets;
    g_lastOut = row.OutOctets;
    g_lastQpc = now;
    g_haveBase = TRUE;
}

/* ------------------------------------------------------------------ theme */
static void ReadTheme(void)
{
    DWORD v = 0, cb = sizeof v;
    if (RegGetValueW(HKEY_CURRENT_USER,
                     L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                     L"SystemUsesLightTheme", RRF_RT_REG_DWORD, NULL, &v, &cb) != ERROR_SUCCESS)
        v = 0;
    g_light = v != 0;
}

/* ------------------------------------------------------------------ overlay surface */
static void FreeSurface(void)
{
    if (g_memDC) {
        SelectObject(g_memDC, g_oldBmp);
        SelectObject(g_maskDC, g_oldMask);
        DeleteObject(g_bmp);
        DeleteObject(g_maskBmp);
        DeleteDC(g_memDC);
        DeleteDC(g_maskDC);
        g_memDC = g_maskDC = NULL;
    }
    if (g_font) { DeleteObject(g_font); g_font = NULL; }
}

static HBITMAP MakeDib(HDC dc, int w, int h, DWORD **bits)
{
    BITMAPINFO bi;
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;                     /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    return CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)bits, NULL, 0);
}

/* (Re)build fonts, metrics and DIBs for current DPI / taskbar height. */
static void BuildSurface(int taskbarH)
{
    LOGFONTW lf;
    HDC screen;
    SIZE sz;
    HFONT old;

    FreeSurface();
    ZeroMemory(&lf, sizeof lf);
    /* Match the Windows 11 taskbar clock: Segoe UI Variable, 12 epx, regular.
     * Override via HKCU\Software\NetMon: FontFace (SZ), FontSize (DWORD, px @96dpi), FontWeight (DWORD). */
    lf.lfHeight = -Sc((int)RegGetDword(L"FontSize", 12));
    lf.lfWeight = (LONG)RegGetDword(L"FontWeight", FW_NORMAL);
    lf.lfQuality = ANTIALIASED_QUALITY;             /* grayscale AA -> usable as alpha */
    lf.lfCharSet = DEFAULT_CHARSET;
    {
        DWORD cb = sizeof lf.lfFaceName;
        if (RegGetValueW(HKEY_CURRENT_USER, APP_KEY, L"FontFace", RRF_RT_REG_SZ, NULL, lf.lfFaceName, &cb) != ERROR_SUCCESS)
            lstrcpyW(lf.lfFaceName, L"Segoe UI Variable Text");
    }
    g_font = CreateFontIndirectW(&lf);
    {
        /* GDI silently substitutes missing faces: verify, fall back to Segoe UI (Win10) */
        WCHAR got[LF_FACESIZE];
        HDC dc = GetDC(NULL);
        HFONT o = (HFONT)SelectObject(dc, g_font);
        GetTextFaceW(dc, LF_FACESIZE, got);
        SelectObject(dc, o);
        ReleaseDC(NULL, dc);
        if (lstrcmpiW(got, lf.lfFaceName) != 0) {
            DeleteObject(g_font);
            lstrcpyW(lf.lfFaceName, L"Segoe UI");
            g_font = CreateFontIndirectW(&lf);
        }
    }

    screen = GetDC(NULL);
    g_memDC = CreateCompatibleDC(screen);
    g_maskDC = CreateCompatibleDC(screen);
    old = (HFONT)SelectObject(g_maskDC, g_font);
    GetTextExtentPoint32W(g_maskDC, L"\x2193", 1, &sz);
    g_arrowW = sz.cx + Sc(3);
    g_lineH = sz.cy;
    GetTextExtentPoint32W(g_maskDC, L"888.8 Mbps", 10, &sz);
    g_textW = g_arrowW + sz.cx;
    SelectObject(g_maskDC, old);

    g_pad = Sc(6);
    g_gap = Sc(8);
    g_graphW = Sc(HIST);                            /* 1 px / s at 100 %  */
    g_h = taskbarH > 0 ? taskbarH : Sc(48);
    g_w = g_pad + g_textW + g_gap + g_graphW + g_pad;

    g_bmp = MakeDib(screen, g_w, g_h, &g_px);
    g_maskBmp = MakeDib(screen, g_w, g_h, &g_maskPx);
    ReleaseDC(NULL, screen);
    g_oldBmp = (HBITMAP)SelectObject(g_memDC, g_bmp);
    g_oldMask = (HBITMAP)SelectObject(g_maskDC, g_maskBmp);
    SelectObject(g_maskDC, g_font);
    SetBkMode(g_maskDC, TRANSPARENT);
    SetTextColor(g_maskDC, RGB(255, 255, 255));
}

/* premultiplied BGRA from COLORREF + alpha (0..255) */
static DWORD Pm(COLORREF c, int a)
{
    DWORD r = GetRValue(c) * a / 255, g = GetGValue(c) * a / 255, b = GetBValue(c) * a / 255;
    return ((DWORD)a << 24) | (r << 16) | (g << 8) | b;
}

/* src-over blend of premultiplied pixel */
static void Blend(DWORD *dst, DWORD src)
{
    DWORD sa = src >> 24, inv = 255 - sa, d = *dst;
    DWORD a = sa + ((d >> 24) * inv) / 255;
    DWORD r = ((src >> 16) & 255) + (((d >> 16) & 255) * inv) / 255;
    DWORD g = ((src >> 8) & 255) + (((d >> 8) & 255) * inv) / 255;
    DWORD b = (src & 255) + ((d & 255) * inv) / 255;
    *dst = (a << 24) | (r << 16) | (g << 8) | b;
}

static void FillRectPx(int x0, int y0, int x1, int y1, DWORD c)
{
    int x, y;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > g_w) x1 = g_w;
    if (y1 > g_h) y1 = g_h;
    for (y = y0; y < y1; y++)
        for (x = x0; x < x1; x++)
            Blend(&g_px[y * g_w + x], c);
}

/* composite text mask (coverage in R) inside rect using colour */
static void CompositeMask(int x0, int y0, int x1, int y1, COLORREF c)
{
    int x, y;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > g_w) x1 = g_w;
    if (y1 > g_h) y1 = g_h;
    for (y = y0; y < y1; y++)
        for (x = x0; x < x1; x++) {
            DWORD m = g_maskPx[y * g_w + x];
            int cov = (int)((m >> 16) & 255);
            if (cov) Blend(&g_px[y * g_w + x], Pm(c, cov));
        }
}

static void Render(void)
{
    WCHAR sdown[24], sup[24];
    float rx = 0, tx = 0, maxv = MIN_SCALE_BPS;
    int i, x, gx0, gy0, gy1, gh, ty0, newest;
    COLORREF fg = g_light ? RGB(0x1A, 0x1A, 0x1A) : RGB(0xFF, 0xFF, 0xFF);
    RECT rc;
    int th = Sc(1) > 1 ? Sc(1) : 1;                 /* line thickness */
    int prevYr = -1, prevYt = -1;
    POINT ptSrc = {0, 0}, ptDst;
    SIZE size;
    BLENDFUNCTION bf = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};

    if (!g_memDC) return;
    newest = g_head;
    if (newest >= 0) { rx = g_rx[newest]; tx = g_tx[newest]; }
    for (i = 0; i < HIST; i++) {
        if (g_rx[i] > maxv) maxv = g_rx[i];
        if (g_tx[i] > maxv) maxv = g_tx[i];
    }

    /* background: alpha 1 keeps the whole window hit-testable but invisible */
    for (i = 0; i < g_w * g_h; i++) g_px[i] = 0x01000000;

    /* text into mask */
    ZeroMemory(g_maskPx, (size_t)g_w * g_h * 4);
    FormatRate(rx, sdown, ARRAYSIZE(sdown));
    FormatRate(tx, sup, ARRAYSIZE(sup));
    ty0 = (g_h - 2 * g_lineH) / 2;
    if (ty0 < 0) ty0 = 0;
    TextOutW(g_maskDC, g_pad, ty0, L"\x2191", 1);                   /* up   */
    TextOutW(g_maskDC, g_pad, ty0 + g_lineH, L"\x2193", 1);         /* down */
    SetRect(&rc, g_pad + g_arrowW, ty0, g_pad + g_textW, ty0 + g_lineH);
    DrawTextW(g_maskDC, sup, -1, &rc, DT_RIGHT | DT_SINGLELINE | DT_NOPREFIX);
    OffsetRect(&rc, 0, g_lineH);
    DrawTextW(g_maskDC, sdown, -1, &rc, DT_RIGHT | DT_SINGLELINE | DT_NOPREFIX);
    GdiFlush();

    CompositeMask(g_pad, ty0, g_pad + g_arrowW, ty0 + g_lineH, COL_UP);
    CompositeMask(g_pad, ty0 + g_lineH, g_pad + g_arrowW, ty0 + 2 * g_lineH, COL_DOWN);
    CompositeMask(g_pad + g_arrowW, ty0, g_pad + g_textW, ty0 + 2 * g_lineH, fg);

    /* graph box */
    gx0 = g_pad + g_textW + g_gap;
    gy0 = Sc(8);
    gy1 = g_h - Sc(8);
    if (gy1 - gy0 < Sc(16)) { gy0 = Sc(2); gy1 = g_h - Sc(2); }
    gh = gy1 - gy0;
    FillRectPx(gx0, gy0, gx0 + g_graphW, gy1, Pm(fg, 0x18));
    FillRectPx(gx0, gy1 - 1, gx0 + g_graphW, gy1, Pm(fg, 0x40));   /* baseline */

    if (newest >= 0) {
        for (x = 0; x < g_graphW; x++) {
            /* oldest sample at the left, newest at the right */
            int age = HIST - 1 - (x * HIST) / g_graphW;             /* 59..0 */
            int idx = (newest - age + HIST) % HIST;
            int yr = gy1 - (int)((g_rx[idx] / maxv) * (gh - 1) + 0.5f);
            int yt = gy1 - (int)((g_tx[idx] / maxv) * (gh - 1) + 0.5f);
            int lo, hi;
            /* download: filled area + top line */
            if (yr < gy1) FillRectPx(gx0 + x, yr, gx0 + x + 1, gy1, Pm(COL_DOWN, 0x70));
            lo = prevYr < 0 ? yr : (prevYr < yr ? prevYr : yr);
            hi = prevYr < 0 ? yr : (prevYr > yr ? prevYr : yr);
            FillRectPx(gx0 + x, lo - th + 1, gx0 + x + 1, hi + 1, Pm(COL_DOWN, 0xFF));
            /* upload: line */
            lo = prevYt < 0 ? yt : (prevYt < yt ? prevYt : yt);
            hi = prevYt < 0 ? yt : (prevYt > yt ? prevYt : yt);
            FillRectPx(gx0 + x, lo - th + 1, gx0 + x + 1, hi + 1, Pm(COL_UP, 0xFF));
            prevYr = yr;
            prevYt = yt;
        }
    }

    size.cx = g_w;
    size.cy = g_h;
    {
        RECT wr;
        GetWindowRect(g_wnd, &wr);
        ptDst.x = wr.left;
        ptDst.y = wr.top;
    }
    UpdateLayeredWindow(g_wnd, NULL, &ptDst, &size, g_memDC, &ptSrc, 0, &bf, ULW_ALPHA);
}

/* ------------------------------------------------------------------ placement */
static HWND TrayWnd(void) { return FindWindowW(L"Shell_TrayWnd", NULL); }

static int AutoOffsetRight(HWND tray, const RECT *tr)
{
    /* distance (px) from taskbar's right edge to overlay's right edge */
    HWND notify = FindWindowExW(tray, NULL, L"TrayNotifyWnd", NULL);
    RECT nr;
    if (notify && GetWindowRect(notify, &nr) && nr.right > nr.left && nr.left > tr->left)
        return (tr->right - nr.left) + Sc(4);
    return Sc(330);
}

static void ClampX(int *x)
{
    if (*x < g_trayRc.left) *x = g_trayRc.left;
    if (*x + g_w > g_trayRc.right) *x = g_trayRc.right - g_w;
}

/* Is the taskbar meaningfully on screen? (auto-hide moves it away) */
static BOOL TrayVisible(HWND tray, const RECT *tr)
{
    MONITORINFO mi;
    RECT is;
    HMONITOR mon = MonitorFromWindow(tray, MONITOR_DEFAULTTOPRIMARY);
    mi.cbSize = sizeof mi;
    if (!IsWindowVisible(tray) || !GetMonitorInfoW(mon, &mi)) return FALSE;
    if (!IntersectRect(&is, &mi.rcMonitor, tr)) return FALSE;
    return (is.bottom - is.top) * 2 >= (tr->bottom - tr->top);
}

static BOOL FullscreenActive(void)
{
    QUERY_USER_NOTIFICATION_STATE st;
    if (SHQueryUserNotificationState(&st) != S_OK) return FALSE;
    return st == QUNS_BUSY || st == QUNS_RUNNING_D3D_FULL_SCREEN || st == QUNS_PRESENTATION_MODE;
}

/* keep overlay above the taskbar in the topmost band */
static void EnsureAboveTray(void)
{
    HWND tray = TrayWnd(), w;
    if (!tray || g_hidden) return;
    for (w = GetTopWindow(NULL); w; w = GetWindow(w, GW_HWNDNEXT)) {
        if (w == g_wnd) return;                     /* already above */
        if (w == tray) break;
    }
    SetWindowPos(g_wnd, HWND_TOPMOST, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER);
}

static void Reposition(BOOL force)
{
    HWND tray = TrayWnd();
    RECT tr;
    UINT dpi;
    int x, off;
    BOOL hide;

    if (!tray || !GetWindowRect(tray, &tr)) {
        if (!g_hidden) { ShowWindow(g_wnd, SW_HIDE); g_hidden = TRUE; }
        return;
    }
    hide = !TrayVisible(tray, &tr) || FullscreenActive() || (tr.bottom - tr.top) > (tr.right - tr.left);
    if (hide) {
        if (!g_hidden) { ShowWindow(g_wnd, SW_HIDE); g_hidden = TRUE; }
        return;
    }

    dpi = GetDpiForWindow(tray);
    if (!dpi) dpi = 96;
    if (force || dpi != g_dpi || !EqualRect(&tr, &g_trayRc) || !g_memDC) {
        BOOL rebuild = force || dpi != g_dpi || !g_memDC ||
                       (tr.bottom - tr.top) != (g_trayRc.bottom - g_trayRc.top);
        g_dpi = dpi;
        g_trayRc = tr;
        if (rebuild) BuildSurface(tr.bottom - tr.top);
        force = TRUE;
    }
    /* Track the tray's left edge every tick: tray icons often appear after
     * autostart at logon, and the clock width can change. */
    if (!g_down) {
        RECT cur;
        off = g_offsetRight96 >= 0 ? Sc(g_offsetRight96) : AutoOffsetRight(tray, &tr);
        x = tr.right - off - g_w;
        ClampX(&x);
        GetWindowRect(g_wnd, &cur);
        if (force || cur.left != x || cur.top != tr.top || cur.right - cur.left != g_w ||
            cur.bottom - cur.top != g_h) {
            SetWindowPos(g_wnd, HWND_TOPMOST, x, tr.top, g_w, g_h, SWP_NOACTIVATE);
            Render();
        }
    }
    if (g_hidden) {
        ShowWindow(g_wnd, SW_SHOWNOACTIVATE);
        g_hidden = FALSE;
        Render();
    }
    EnsureAboveTray();
}

static void CALLBACK WinEventCb(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD t)
{
    (void)h; (void)ev; (void)obj; (void)child; (void)tid; (void)t;
    if (!g_hidden && hwnd == TrayWnd()) EnsureAboveTray();
    else if (ev == EVENT_SYSTEM_FOREGROUND) Reposition(FALSE);  /* fullscreen enter/exit */
}

/* ------------------------------------------------------------------ autostart */
static BOOL AutostartEnabled(void)
{
    WCHAR cur[MAX_PATH * 2], exe[MAX_PATH], want[MAX_PATH + 4];
    DWORD cb = sizeof cur;
    if (RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE, RRF_RT_REG_SZ, NULL, cur, &cb) != ERROR_SUCCESS)
        return FALSE;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf(want, ARRAYSIZE(want), L"\"%s\"", exe);
    want[ARRAYSIZE(want) - 1] = 0;
    return lstrcmpiW(cur, want) == 0;
}

static void SetAutostart(BOOL on)
{
    if (on) {
        WCHAR exe[MAX_PATH], val[MAX_PATH + 4];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        _snwprintf(val, ARRAYSIZE(val), L"\"%s\"", exe);
        val[ARRAYSIZE(val) - 1] = 0;
        RegSetKeyValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE, REG_SZ, val,
                        (DWORD)((lstrlenW(val) + 1) * sizeof(WCHAR)));
    } else {
        RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE);
    }
}

/* ------------------------------------------------------------------ resource monitor */
/* Resource Monitor restores the tab marked focused="true" in
 * %LOCALAPPDATA%\resmon.resmoncfg. Move that flag to the Network tab. */
static void PatchResmonCfg(void)
{
    WCHAR path[MAX_PATH], tmp[MAX_PATH];
    HANDLE f;
    DWORD size, rd, wr;
    char *src, *dst, *p, *q, *net;
    static const char FOC[] = " focused=\"true\"";
    static const char NET[] = "<tab id=\"Network\"";
    size_t focLen = sizeof FOC - 1, netLen = sizeof NET - 1;

    if (!GetEnvironmentVariableW(L"LOCALAPPDATA", path, MAX_PATH)) return;
    lstrcatW(path, L"\\resmon.resmoncfg");
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;          /* first run: resmon opens on Overview */
    size = GetFileSize(f, NULL);
    if (size == INVALID_FILE_SIZE || size > (1u << 20)) { CloseHandle(f); return; }
    src = (char *)HeapAlloc(GetProcessHeap(), 0, size + 1);
    dst = (char *)HeapAlloc(GetProcessHeap(), 0, size + focLen + 1);
    if (!src || !dst || !ReadFile(f, src, size, &rd, NULL) || rd != size) {
        CloseHandle(f);
        goto done;
    }
    CloseHandle(f);
    src[size] = 0;
    if (!strstr(src, NET)) goto done;

    /* copy without any focused flags */
    q = dst;
    for (p = src; *p;) {
        if (strncmp(p, FOC, focLen) == 0) { p += focLen; continue; }
        *q++ = *p++;
    }
    *q = 0;
    /* insert after <tab id="Network" */
    net = strstr(dst, NET);
    if (!net) goto done;
    net += netLen;
    memmove(net + focLen, net, (size_t)(q - net) + 1);
    memcpy(net, FOC, focLen);
    q += focLen;

    lstrcpyW(tmp, path);
    lstrcatW(tmp, L".netmon.tmp");
    f = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) goto done;
    if (WriteFile(f, dst, (DWORD)(q - dst), &wr, NULL) && wr == (DWORD)(q - dst)) {
        CloseHandle(f);
        MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING);
    } else {
        CloseHandle(f);
        DeleteFileW(tmp);
    }
done:
    if (src) HeapFree(GetProcessHeap(), 0, src);
    if (dst) HeapFree(GetProcessHeap(), 0, dst);
}

static void OpenResourceMonitor(void)
{
    HWND w = FindWindowW(L"WdcWindow", NULL);
    if (w) {                                        /* already open: just surface it */
        if (IsIconic(w)) ShowWindow(w, SW_RESTORE);
        SetForegroundWindow(w);
        return;
    }
    PatchResmonCfg();
    ShellExecuteW(NULL, L"open", L"resmon.exe", NULL, NULL, SW_SHOWNORMAL);
}

/* ================================================================== popup */
typedef struct {
    DWORD  pid;
    WORD   lport, rport;
    BYTE   proto;          /* 0 TCP4, 1 TCP6, 2 UDP4, 3 UDP6 */
    BYTE   state;          /* MIB_TCP_STATE, 0 for UDP      */
    BYTE   lip[16], rip[16];
    const WCHAR *name;
    WCHAR  lstr[48], rstr[48];
} Row;

typedef struct { DWORD pid; const WCHAR *name; } PidName;

static Row     *g_rows;
static int      g_nRows, g_capRows;
static int     *g_view;            /* indices into g_rows (filtered + sorted) */
static int      g_nView;
static PidName *g_pn;
static int      g_nPn;
static WCHAR   *g_namePool;
static void    *g_scratch;
static DWORD    g_scratchSize;
static int      g_sortCol = 0, g_sortDesc = 0;
static HWND     g_list, g_search, g_connOnly, g_autoRef, g_count;
static HFONT    g_popFont;
static UINT     g_popDpi = 96;
static WCHAR    g_filter[128];

static const WCHAR *const kProto[] = {L"TCP", L"TCPv6", L"UDP", L"UDPv6"};
static const WCHAR *const kState[] = {
    L"", L"Closed", L"Listen", L"SYN sent", L"SYN received", L"Established", L"FIN wait 1",
    L"FIN wait 2", L"Close wait", L"Closing", L"Last ACK", L"Time wait", L"Delete TCB"};

static const struct { const WCHAR *title; int w; int fmt; } kCols[] = {
    {L"Process", 170, LVCFMT_LEFT}, {L"PID", 60, LVCFMT_RIGHT}, {L"Proto", 60, LVCFMT_LEFT},
    {L"Local address", 170, LVCFMT_LEFT}, {L"L.Port", 60, LVCFMT_RIGHT},
    {L"Remote address", 190, LVCFMT_LEFT}, {L"R.Port", 60, LVCFMT_RIGHT},
    {L"State", 100, LVCFMT_LEFT}};
#define NCOLS ((int)ARRAYSIZE(kCols))

static void *Grow(void *p, size_t bytes)
{
    return p ? HeapReAlloc(GetProcessHeap(), 0, p, bytes) : HeapAlloc(GetProcessHeap(), 0, bytes);
}

static void FreeP(void **p)
{
    if (*p) { HeapFree(GetProcessHeap(), 0, *p); *p = NULL; }
}

static void FreePopupData(void)
{
    FreeP((void **)&g_rows);
    FreeP((void **)&g_view);
    FreeP((void **)&g_pn);
    FreeP((void **)&g_namePool);
    FreeP(&g_scratch);
    g_nRows = g_capRows = g_nView = g_nPn = 0;
    g_scratchSize = 0;
}

static int CmpPid(const void *a, const void *b)
{
    DWORD x = ((const PidName *)a)->pid, y = ((const PidName *)b)->pid;
    return x < y ? -1 : x > y;
}

static void LoadProcessNames(void)
{
    HANDLE snap;
    PROCESSENTRY32W pe;
    int cap = 512, poolCap = 512 * 24, poolLen = 0, i;
    DWORD *offs;

    FreeP((void **)&g_pn);
    FreeP((void **)&g_namePool);
    g_nPn = 0;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    offs = (DWORD *)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(DWORD) * 2);
    g_namePool = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, poolCap * sizeof(WCHAR));
    pe.dwSize = sizeof pe;
    if (offs && g_namePool && Process32FirstW(snap, &pe)) {
        do {
            int len = lstrlenW(pe.szExeFile) + 1;
            if (pe.th32ProcessID == 0) { lstrcpyW(pe.szExeFile, L"System Idle"); len = 12; }
            if (g_nPn == cap) {
                cap *= 2;
                offs = (DWORD *)Grow(offs, cap * sizeof(DWORD) * 2);
                if (!offs) break;
            }
            if (poolLen + len > poolCap) {
                poolCap = (poolLen + len) * 2;
                g_namePool = (WCHAR *)Grow(g_namePool, poolCap * sizeof(WCHAR));
                if (!g_namePool) break;
            }
            memcpy(g_namePool + poolLen, pe.szExeFile, len * sizeof(WCHAR));
            offs[g_nPn * 2] = pe.th32ProcessID;
            offs[g_nPn * 2 + 1] = (DWORD)poolLen;
            poolLen += len;
            g_nPn++;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (offs && g_namePool && g_nPn) {
        g_pn = (PidName *)HeapAlloc(GetProcessHeap(), 0, g_nPn * sizeof(PidName));
        if (g_pn) {
            for (i = 0; i < g_nPn; i++) {
                g_pn[i].pid = offs[i * 2];
                g_pn[i].name = g_namePool + offs[i * 2 + 1];
            }
            qsort(g_pn, g_nPn, sizeof(PidName), CmpPid);
        }
    }
    if (!g_pn) g_nPn = 0;
    if (offs) HeapFree(GetProcessHeap(), 0, offs);
}

static const WCHAR *NameFor(DWORD pid)
{
    PidName key, *hit;
    if (pid == 4) return L"System";
    key.pid = pid;
    hit = g_pn ? (PidName *)bsearch(&key, g_pn, g_nPn, sizeof(PidName), CmpPid) : NULL;
    return hit ? hit->name : L"?";
}

static Row *NewRow(void)
{
    if (g_nRows == g_capRows) {
        int nc = g_capRows ? g_capRows * 2 : 256;
        Row *n = (Row *)Grow(g_rows, (size_t)nc * sizeof(Row));
        if (!n) return NULL;
        g_rows = n;
        g_capRows = nc;
    }
    return &g_rows[g_nRows++];
}

static WORD Port(DWORD p) { return (WORD)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF)); }

static void Ip4Str(const BYTE *b, WCHAR *out) { wsprintfW(out, L"%u.%u.%u.%u", b[0], b[1], b[2], b[3]); }

static void Ip6Str(const BYTE *b, DWORD scope, WCHAR *out)
{
    RtlIpv6AddressToStringW((const IN6_ADDR *)b, out);
    if (scope) wsprintfW(out + lstrlenW(out), L"%%%lu", scope);
}

/* fetch a table into g_scratch, growing as needed */
static BOOL FetchTable(BOOL tcp, ULONG af)
{
    int tries;
    for (tries = 0; tries < 4; tries++) {
        DWORD sz = g_scratchSize, rc;
        rc = tcp ? GetExtendedTcpTable(g_scratch, &sz, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0)
                 : GetExtendedUdpTable(g_scratch, &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0);
        if (rc == NO_ERROR) return TRUE;
        if (rc != ERROR_INSUFFICIENT_BUFFER) return FALSE;
        sz += sz / 4 + 1024;
        {
            void *n = Grow(g_scratch, sz);
            if (!n) return FALSE;
            g_scratch = n;
            g_scratchSize = sz;
        }
    }
    return FALSE;
}

static void CollectRows(void)
{
    DWORD i;
    Row *r;
    g_nRows = 0;
    LoadProcessNames();

    if (FetchTable(TRUE, AF_INET)) {
        MIB_TCPTABLE_OWNER_PID *t = (MIB_TCPTABLE_OWNER_PID *)g_scratch;
        for (i = 0; i < t->dwNumEntries && (r = NewRow()); i++) {
            MIB_TCPROW_OWNER_PID *e = &t->table[i];
            ZeroMemory(r, sizeof *r);
            r->proto = 0;
            r->pid = e->dwOwningPid;
            r->state = (BYTE)e->dwState;
            memcpy(r->lip, &e->dwLocalAddr, 4);
            memcpy(r->rip, &e->dwRemoteAddr, 4);
            r->lport = Port(e->dwLocalPort);
            r->rport = e->dwState == MIB_TCP_STATE_LISTEN ? 0 : Port(e->dwRemotePort);
            Ip4Str(r->lip, r->lstr);
            Ip4Str(r->rip, r->rstr);
        }
    }
    if (FetchTable(TRUE, AF_INET6)) {
        MIB_TCP6TABLE_OWNER_PID *t = (MIB_TCP6TABLE_OWNER_PID *)g_scratch;
        for (i = 0; i < t->dwNumEntries && (r = NewRow()); i++) {
            MIB_TCP6ROW_OWNER_PID *e = &t->table[i];
            ZeroMemory(r, sizeof *r);
            r->proto = 1;
            r->pid = e->dwOwningPid;
            r->state = (BYTE)e->dwState;
            memcpy(r->lip, e->ucLocalAddr, 16);
            memcpy(r->rip, e->ucRemoteAddr, 16);
            r->lport = Port(e->dwLocalPort);
            r->rport = e->dwState == MIB_TCP_STATE_LISTEN ? 0 : Port(e->dwRemotePort);
            Ip6Str(r->lip, e->dwLocalScopeId, r->lstr);
            Ip6Str(r->rip, e->dwRemoteScopeId, r->rstr);
        }
    }
    if (FetchTable(FALSE, AF_INET)) {
        MIB_UDPTABLE_OWNER_PID *t = (MIB_UDPTABLE_OWNER_PID *)g_scratch;
        for (i = 0; i < t->dwNumEntries && (r = NewRow()); i++) {
            MIB_UDPROW_OWNER_PID *e = &t->table[i];
            ZeroMemory(r, sizeof *r);
            r->proto = 2;
            r->pid = e->dwOwningPid;
            memcpy(r->lip, &e->dwLocalAddr, 4);
            r->lport = Port(e->dwLocalPort);
            Ip4Str(r->lip, r->lstr);
            lstrcpyW(r->rstr, L"*");
        }
    }
    if (FetchTable(FALSE, AF_INET6)) {
        MIB_UDP6TABLE_OWNER_PID *t = (MIB_UDP6TABLE_OWNER_PID *)g_scratch;
        for (i = 0; i < t->dwNumEntries && (r = NewRow()); i++) {
            MIB_UDP6ROW_OWNER_PID *e = &t->table[i];
            ZeroMemory(r, sizeof *r);
            r->proto = 3;
            r->pid = e->dwOwningPid;
            memcpy(r->lip, e->ucLocalAddr, 16);
            r->lport = Port(e->dwLocalPort);
            Ip6Str(r->lip, e->dwLocalScopeId, r->lstr);
            lstrcpyW(r->rstr, L"*");
        }
    }
    for (i = 0; i < (DWORD)g_nRows; i++) g_rows[i].name = NameFor(g_rows[i].pid);
    /* scratch buffer no longer needed until next refresh; keep it (reused every 2 s) */
}

static int CmpU(unsigned a, unsigned b) { return a < b ? -1 : a > b; }

static int CmpAddr(const Row *a, const Row *b, BOOL remote)
{
    int fa = a->proto & 1, fb = b->proto & 1, c;
    if (fa != fb) return fa - fb;
    c = memcmp(remote ? a->rip : a->lip, remote ? b->rip : b->lip, fa ? 16 : 4);
    return c;
}

static int __cdecl CmpView(const void *pa, const void *pb)
{
    const Row *a = &g_rows[*(const int *)pa], *b = &g_rows[*(const int *)pb];
    int c = 0;
    switch (g_sortCol) {
    case 0: c = lstrcmpiW(a->name, b->name); break;
    case 1: c = CmpU(a->pid, b->pid); break;
    case 2: c = CmpU(a->proto, b->proto); break;
    case 3: c = CmpAddr(a, b, FALSE); break;
    case 4: c = CmpU(a->lport, b->lport); break;
    case 5: c = CmpAddr(a, b, TRUE); break;
    case 6: c = CmpU(a->rport, b->rport); break;
    case 7: c = lstrcmpiW(kState[a->state < 13 ? a->state : 0], kState[b->state < 13 ? b->state : 0]); break;
    }
    if (!c) c = CmpU(a->pid, b->pid);
    if (!c) c = CmpU(a->lport, b->lport);
    if (!c) c = CmpU(a->rport, b->rport);
    return g_sortDesc ? -c : c;
}

static BOOL RowMatches(const Row *r, const WCHAR *needle, BOOL connOnly)
{
    WCHAR hay[320];
    if (connOnly && (r->proto >= 2 || r->state == MIB_TCP_STATE_LISTEN)) return FALSE;
    if (!needle[0]) return TRUE;
    _snwprintf(hay, ARRAYSIZE(hay), L"%s %lu %s %s:%u %s:%u %s", r->name, r->pid, kProto[r->proto],
               r->lstr, r->lport, r->rstr, r->rport, kState[r->state < 13 ? r->state : 0]);
    hay[ARRAYSIZE(hay) - 1] = 0;
    CharLowerW(hay);
    return wcsstr(hay, needle) != NULL;
}

static void UpdateSortArrows(void)
{
    HWND hdr = ListView_GetHeader(g_list);
    int i;
    for (i = 0; i < NCOLS; i++) {
        HDITEMW hi;
        hi.mask = HDI_FORMAT;
        Header_GetItem(hdr, i, &hi);
        hi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == g_sortCol) hi.fmt |= g_sortDesc ? HDF_SORTDOWN : HDF_SORTUP;
        Header_SetItem(hdr, i, &hi);
    }
}

/* key for preserving the focused row across refreshes */
typedef struct { DWORD pid; WORD lport, rport; BYTE proto; BYTE rip[16]; BOOL valid; } RowKey;

static RowKey FocusedKey(void)
{
    RowKey k;
    int i = ListView_GetNextItem(g_list, -1, LVNI_FOCUSED);
    ZeroMemory(&k, sizeof k);
    if (i >= 0 && i < g_nView) {
        const Row *r = &g_rows[g_view[i]];
        k.pid = r->pid; k.lport = r->lport; k.rport = r->rport; k.proto = r->proto;
        memcpy(k.rip, r->rip, 16);
        k.valid = TRUE;
    }
    return k;
}

static void ApplyView(BOOL keepFocus)
{
    WCHAR needle[128], buf[64];
    BOOL connOnly = Button_GetCheck(g_connOnly) == BST_CHECKED;
    RowKey k;
    int i;

    if (keepFocus) k = FocusedKey();
    else ZeroMemory(&k, sizeof k);
    lstrcpynW(needle, g_filter, ARRAYSIZE(needle));
    CharLowerW(needle);

    FreeP((void **)&g_view);
    g_view = (int *)HeapAlloc(GetProcessHeap(), 0, (size_t)(g_nRows ? g_nRows : 1) * sizeof(int));
    g_nView = 0;
    if (g_view)
        for (i = 0; i < g_nRows; i++)
            if (RowMatches(&g_rows[i], needle, connOnly)) g_view[g_nView++] = i;
    qsort(g_view, g_nView, sizeof(int), CmpView);

    ListView_SetItemCountEx(g_list, g_nView, LVSICF_NOSCROLL);
    ListView_SetItemState(g_list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (k.valid) {
        for (i = 0; i < g_nView; i++) {
            const Row *r = &g_rows[g_view[i]];
            if (r->pid == k.pid && r->lport == k.lport && r->rport == k.rport && r->proto == k.proto &&
                !memcmp(r->rip, k.rip, 16)) {
                ListView_SetItemState(g_list, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                break;
            }
        }
    }
    InvalidateRect(g_list, NULL, FALSE);
    _snwprintf(buf, ARRAYSIZE(buf), L"%d of %d", g_nView, g_nRows);
    buf[ARRAYSIZE(buf) - 1] = 0;
    SetWindowTextW(g_count, buf);
}

static void RefreshPopup(BOOL keepFocus)
{
    CollectRows();
    ApplyView(keepFocus);
}

static void CopySelection(void)
{
    int i = -1, n = 0, cap = 4096;
    WCHAR *buf, line[400];
    HGLOBAL h;
    buf = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(WCHAR));
    if (!buf) return;
    buf[0] = 0;
    while ((i = ListView_GetNextItem(g_list, i, LVNI_SELECTED)) >= 0) {
        const Row *r = &g_rows[g_view[i]];
        int len = _snwprintf(line, ARRAYSIZE(line), L"%s\t%lu\t%s\t%s\t%u\t%s\t%u\t%s\r\n", r->name, r->pid,
                             kProto[r->proto], r->lstr, r->lport, r->rstr, r->rport,
                             kState[r->state < 13 ? r->state : 0]);
        if (len < 0) continue;
        if (n + len + 1 > cap) {
            WCHAR *nb;
            cap = (n + len + 1) * 2;
            nb = (WCHAR *)Grow(buf, cap * sizeof(WCHAR));
            if (!nb) break;
            buf = nb;
        }
        memcpy(buf + n, line, (len + 1) * sizeof(WCHAR));
        n += len;
    }
    if (n && OpenClipboard(g_pop)) {
        EmptyClipboard();
        h = GlobalAlloc(GMEM_MOVEABLE, (n + 1) * sizeof(WCHAR));
        if (h) {
            memcpy(GlobalLock(h), buf, (n + 1) * sizeof(WCHAR));
            GlobalUnlock(h);
            if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
        }
        CloseClipboard();
    }
    HeapFree(GetProcessHeap(), 0, buf);
}

static void PopupFonts(HWND hwnd)
{
    NONCLIENTMETRICSW ncm;
    HWND c;
    g_popDpi = GetDpiForWindow(hwnd);
    if (!g_popDpi) g_popDpi = 96;
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0, g_popDpi);
    if (g_popFont) DeleteObject(g_popFont);
    g_popFont = CreateFontIndirectW(&ncm.lfMessageFont);
    for (c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
        SendMessageW(c, WM_SETFONT, (WPARAM)g_popFont, TRUE);
}

static int PS(int v) { return MulDiv(v, (int)g_popDpi, 96); }

static void PopupLayout(HWND hwnd)
{
    RECT rc;
    int m = PS(8), h = PS(24), y, w;
    GetClientRect(hwnd, &rc);
    w = rc.right;
    y = m;
    MoveWindow(g_search, m, y, PS(320), h, TRUE);
    MoveWindow(g_connOnly, m + PS(332), y, PS(120), h, TRUE);
    MoveWindow(g_autoRef, m + PS(458), y, PS(110), h, TRUE);
    MoveWindow(g_count, w - m - PS(140), y + PS(3), PS(140), h, TRUE);
    MoveWindow(g_list, 0, y + h + m, w, rc.bottom - (y + h + m), TRUE);
}

static LRESULT CALLBACK PopupProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        int i;
        LVCOLUMNW col;
        g_popDpi = GetDpiForWindow(hwnd);
        g_search = CreateWindowExW(0, WC_EDITW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
                                   0, 0, 0, 0, hwnd, (HMENU)IDC_SEARCH, g_hinst, NULL);
        SendMessageW(g_search, EM_SETCUEBANNER, TRUE, (LPARAM)L"Filter: process, PID, IP, port, state  (Ctrl+F)");
        SendMessageW(g_search, EM_LIMITTEXT, ARRAYSIZE(g_filter) - 1, 0);
        g_connOnly = CreateWindowExW(0, WC_BUTTONW, L"Connected only", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                     0, 0, 0, 0, hwnd, (HMENU)IDC_CONNONLY, g_hinst, NULL);
        g_autoRef = CreateWindowExW(0, WC_BUTTONW, L"Auto-refresh", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                    0, 0, 0, 0, hwnd, (HMENU)IDC_AUTOREF, g_hinst, NULL);
        Button_SetCheck(g_autoRef, BST_CHECKED);
        g_count = CreateWindowExW(0, WC_STATICW, L"", WS_CHILD | WS_VISIBLE | SS_RIGHT,
                                  0, 0, 0, 0, hwnd, (HMENU)IDC_COUNT, g_hinst, NULL);
        g_list = CreateWindowExW(0, WC_LISTVIEWW, L"",
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS,
                                 0, 0, 0, 0, hwnd, (HMENU)IDC_LIST, g_hinst, NULL);
        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER |
                                                      LVS_EX_HEADERDRAGDROP | LVS_EX_LABELTIP);
        SetWindowTheme(g_list, L"Explorer", NULL);
        for (i = 0; i < NCOLS; i++) {
            col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
            col.pszText = (LPWSTR)kCols[i].title;
            col.cx = MulDiv(kCols[i].w, (int)g_popDpi, 96);
            col.fmt = kCols[i].fmt;
            ListView_InsertColumn(g_list, i, &col);
        }
        PopupFonts(hwnd);
        PopupLayout(hwnd);
        UpdateSortArrows();
        g_filter[0] = 0;
        RefreshPopup(FALSE);
        SetTimer(hwnd, TID_POP_REFRESH, 2000, NULL);
        SetFocus(g_search);
        return 0;
    }
    case WM_SIZE:
        PopupLayout(hwnd);
        return 0;
    case WM_CTLCOLORSTATIC:                         /* checkboxes / label on window background */
        SetBkColor((HDC)wp, GetSysColor(COLOR_WINDOW));
        SetTextColor((HDC)wp, GetSysColor(COLOR_WINDOWTEXT));
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_GETMINMAXINFO:
        ((MINMAXINFO *)lp)->ptMinTrackSize.x = PS(640);
        ((MINMAXINFO *)lp)->ptMinTrackSize.y = PS(240);
        return 0;
    case WM_DPICHANGED: {
        RECT *r = (RECT *)lp;
        UINT old = g_popDpi;
        int i;
        PopupFonts(hwnd);
        for (i = 0; i < NCOLS; i++)
            ListView_SetColumnWidth(g_list, i, MulDiv(ListView_GetColumnWidth(g_list, i), (int)g_popDpi, (int)old));
        SetWindowPos(hwnd, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_TIMER:
        if (wp == TID_POP_REFRESH) {
            if (Button_GetCheck(g_autoRef) == BST_CHECKED && !IsIconic(hwnd)) RefreshPopup(TRUE);
        } else if (wp == TID_POP_FILTER) {
            KillTimer(hwnd, TID_POP_FILTER);
            GetWindowTextW(g_search, g_filter, ARRAYSIZE(g_filter));
            ApplyView(TRUE);
        }
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_SEARCH:
            if (HIWORD(wp) == EN_CHANGE) SetTimer(hwnd, TID_POP_FILTER, 120, NULL);  /* debounce */
            break;
        case IDC_CONNONLY:
            ApplyView(TRUE);
            break;
        case IDCANCEL:
            DestroyWindow(hwnd);
            break;
        }
        return 0;
    case WM_NOTIFY: {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->hwndFrom != g_list) break;
        if (nh->code == LVN_GETDISPINFOW) {
            NMLVDISPINFOW *di = (NMLVDISPINFOW *)lp;
            static WCHAR num[16];
            const Row *r;
            if (!(di->item.mask & LVIF_TEXT) || di->item.iItem >= g_nView) return 0;
            r = &g_rows[g_view[di->item.iItem]];
            switch (di->item.iSubItem) {
            case 0: di->item.pszText = (LPWSTR)r->name; break;
            case 1: wsprintfW(num, L"%lu", r->pid); di->item.pszText = num; break;
            case 2: di->item.pszText = (LPWSTR)kProto[r->proto]; break;
            case 3: di->item.pszText = (LPWSTR)r->lstr; break;
            case 4: wsprintfW(num, L"%u", r->lport); di->item.pszText = num; break;
            case 5: di->item.pszText = (LPWSTR)r->rstr; break;
            case 6:
                if (r->rport || r->proto < 2) wsprintfW(num, L"%u", r->rport); else lstrcpyW(num, L"*");
                di->item.pszText = num;
                break;
            case 7: di->item.pszText = (LPWSTR)kState[r->state < 13 ? r->state : 0]; break;
            }
            return 0;
        }
        if (nh->code == LVN_COLUMNCLICK) {
            NMLISTVIEW *lv = (NMLISTVIEW *)lp;
            if (lv->iSubItem == g_sortCol) g_sortDesc = !g_sortDesc;
            else { g_sortCol = lv->iSubItem; g_sortDesc = 0; }
            UpdateSortArrows();
            ApplyView(TRUE);
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY: {
        RECT r;
        g_nView = 0;
        ListView_SetItemCount(g_list, 0);
        if (GetWindowRect(hwnd, &r) && !IsIconic(hwnd)) {
            RegSetDword(L"PopW96", (DWORD)MulDiv(r.right - r.left, 96, (int)g_popDpi));
            RegSetDword(L"PopH96", (DWORD)MulDiv(r.bottom - r.top, 96, (int)g_popDpi));
        }
        KillTimer(hwnd, TID_POP_REFRESH);
        KillTimer(hwnd, TID_POP_FILTER);
        FreePopupData();
        if (g_popFont) { DeleteObject(g_popFont); g_popFont = NULL; }
        g_pop = NULL;
        g_list = g_search = g_connOnly = g_autoRef = g_count = NULL;
        SetTimer(g_wnd, TID_TRIM, 1500, NULL);      /* give back memory after close */
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void TogglePopup(void)
{
    RECT ov, wa;
    MONITORINFO mi;
    int w, h, x, y;
    if (g_pop) { DestroyWindow(g_pop); return; }

    w = Sc((int)RegGetDword(L"PopW96", 900));
    h = Sc((int)RegGetDword(L"PopH96", 520));
    GetWindowRect(g_wnd, &ov);
    mi.cbSize = sizeof mi;
    GetMonitorInfoW(MonitorFromWindow(g_wnd, MONITOR_DEFAULTTOPRIMARY), &mi);
    wa = mi.rcWork;
    if (w > wa.right - wa.left) w = wa.right - wa.left;
    if (h > wa.bottom - wa.top) h = wa.bottom - wa.top;
    x = ov.right - w;
    y = ov.top >= wa.bottom ? wa.bottom - h - Sc(8) : wa.top + Sc(8);
    if (ov.top < wa.top) y = wa.top + Sc(8);       /* taskbar at top */
    if (x < wa.left) x = wa.left;
    if (x + w > wa.right) x = wa.right - w;

    g_pop = CreateWindowExW(WS_EX_CONTROLPARENT, L"NetMonConns", L"", WS_OVERLAPPEDWINDOW,
                            x, y, w, h, NULL, NULL, g_hinst, NULL);
    if (g_pop) {
        WCHAR title[IF_MAX_STRING_SIZE + 64];
        _snwprintf(title, ARRAYSIZE(title), L"Connections \x2014 default route: %s",
                   g_ifAlias[0] ? g_ifAlias : L"none");
        title[ARRAYSIZE(title) - 1] = 0;
        SetWindowTextW(g_pop, title);
        ShowWindow(g_pop, SW_SHOWNORMAL);
        SetForegroundWindow(g_pop);
    }
}

/* ------------------------------------------------------------------ context menu */
static void ShowMenu(void)
{
    HMENU m = CreatePopupMenu();
    POINT pt;
    WCHAR info[IF_MAX_STRING_SIZE * 2 + 32];
    int cmd;

    _snwprintf(info, ARRAYSIZE(info), L"Interface: %s", g_ifAlias[0] ? g_ifAlias : L"(no default route)");
    info[ARRAYSIZE(info) - 1] = 0;
    AppendMenuW(m, MF_STRING | MF_GRAYED, IDM_IFINFO, info);
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, IDM_RESMON, L"Open Resource Monitor (Network)");
    AppendMenuW(m, MF_STRING | (AutostartEnabled() ? MF_CHECKED : 0), IDM_AUTOSTART, L"Start with Windows");
    AppendMenuW(m, MF_STRING | (g_offsetRight96 < 0 ? MF_GRAYED : 0), IDM_RESETPOS, L"Reset position");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, IDM_EXIT, L"Exit");

    GetCursorPos(&pt);
    /* The overlay is WS_EX_NOACTIVATE, so it can't own a working menu loop:
     * use a hidden normal window that can take foreground (classic tray pattern). */
    SetForegroundWindow(g_menuOwner);
    cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
                         pt.x, pt.y, 0, g_menuOwner, NULL);
    PostMessageW(g_menuOwner, WM_NULL, 0, 0);
    DestroyMenu(m);

    switch (cmd) {
    case IDM_RESMON: OpenResourceMonitor(); break;
    case IDM_AUTOSTART: SetAutostart(!AutostartEnabled()); break;
    case IDM_RESETPOS:
        g_offsetRight96 = -1;
        RegDeleteKeyValueW(HKEY_CURRENT_USER, APP_KEY, L"OffsetRight96");
        Reposition(TRUE);
        break;
    case IDM_EXIT: DestroyWindow(g_wnd); break;
    }
}

/* ------------------------------------------------------------------ overlay wndproc */
static LRESULT CALLBACK OverlayProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == g_msgTaskbarCreated && msg) {        /* explorer restarted */
        SetRectEmpty(&g_trayRc);
        Reposition(TRUE);
        return 0;
    }
    switch (msg) {
    case WM_TIMER:
        if (wp == TID_TICK) {
            Sample();
            Reposition(FALSE);
            if (!g_hidden) Render();
        } else if (wp == TID_TRIM) {
            KillTimer(hwnd, TID_TRIM);
            TrimWorkingSet();
        }
        return 0;
    case WM_APP_NETCHANGE:
        PickInterface();
        return 0;
    case WM_LBUTTONDOWN:
        SetCapture(hwnd);
        g_down = TRUE;
        g_dragging = FALSE;
        GetCursorPos(&g_downPt);
        {
            RECT r;
            GetWindowRect(hwnd, &r);
            g_downX = r.left;
        }
        return 0;
    case WM_MOUSEMOVE:
        if (g_down) {
            POINT p;
            GetCursorPos(&p);
            if (!g_dragging && abs(p.x - g_downPt.x) > GetSystemMetrics(SM_CXDRAG)) g_dragging = TRUE;
            if (g_dragging) {
                int x = g_downX + (p.x - g_downPt.x);
                ClampX(&x);
                SetWindowPos(hwnd, NULL, x, g_trayRc.top, 0, 0,
                             SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            }
        }
        return 0;
    case WM_LBUTTONUP:
        if (g_down) {
            BOOL dragged = g_dragging;              /* ReleaseCapture -> WM_CAPTURECHANGED clears it */
            g_down = FALSE;
            ReleaseCapture();
            if (dragged) {
                RECT r;
                GetWindowRect(hwnd, &r);
                g_offsetRight96 = MulDiv(g_trayRc.right - r.right, 96, (int)g_dpi);
                RegSetDword(L"OffsetRight96", (DWORD)g_offsetRight96);
                g_dragging = FALSE;
                Render();
            } else {
                TogglePopup();
            }
        }
        return 0;
    case WM_CAPTURECHANGED:
        g_down = FALSE;
        g_dragging = FALSE;
        return 0;
    case WM_RBUTTONUP:
        ShowMenu();
        return 0;
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
    case WM_SETTINGCHANGE:
        if (lp && lstrcmpW((LPCWSTR)lp, L"ImmersiveColorSet") == 0) { ReadTheme(); Render(); }
        else Reposition(TRUE);                      /* taskbar size / work area changes */
        return 0;
    case WM_DISPLAYCHANGE:
    case WM_DPICHANGED:
        SetRectEmpty(&g_trayRc);
        Reposition(TRUE);
        return 0;
    case WM_DESTROY:
        if (g_pop) DestroyWindow(g_pop);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ------------------------------------------------------------------ efficiency */
typedef struct { ULONG Version, ControlMask, StateMask; } PPTS;

static void EnableEfficiencyMode(void)
{
    PPTS s = {1 /*PROCESS_POWER_THROTTLING_CURRENT_VERSION*/,
              0x1 | 0x4 /*EXECUTION_SPEED | IGNORE_TIMER_RESOLUTION*/,
              0x1 | 0x4};
    SetProcessInformation(GetCurrentProcess(), (PROCESS_INFORMATION_CLASS)4 /*ProcessPowerThrottling*/,
                          &s, sizeof s);
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
}

/* ------------------------------------------------------------------ entry */
int WINAPI wWinMain(HINSTANCE hi, HINSTANCE prev, PWSTR cmd, int show)
{
    WNDCLASSEXW wc;
    INITCOMMONCONTROLSEX icc;
    HANDLE mutex;
    HWINEVENTHOOK hook1;
    MSG msg;
    (void)prev; (void)cmd; (void)show;

    g_hinst = hi;
    mutex = CreateMutexW(NULL, TRUE, L"Local\\NetMon.Overlay.SingleInstance");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);   /* manifest also sets it */
    EnableEfficiencyMode();
    QueryPerformanceFrequency(&g_qpf);
    ReadTheme();
    {
        DWORD v = RegGetDword(L"OffsetRight96", 0xFFFFFFFF);
        g_offsetRight96 = v == 0xFFFFFFFF ? -1 : (int)v;
    }

    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.lpfnWndProc = OverlayProc;
    wc.lpszClassName = L"NetMonOverlay";
    RegisterClassExW(&wc);

    wc.lpfnWndProc = PopupProc;
    wc.lpszClassName = L"NetMonConns";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1));
    wc.hIconSm = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                   GetSystemMetrics(SM_CYSMICON), 0);
    RegisterClassExW(&wc);

    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"NetMonMenuOwner";
    wc.hbrBackground = NULL;
    RegisterClassExW(&wc);
    g_menuOwner = CreateWindowExW(WS_EX_TOOLWINDOW, L"NetMonMenuOwner", L"", WS_POPUP, 0, 0, 0, 0,
                                  NULL, NULL, hi, NULL);

    g_msgTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    g_wnd = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                            L"NetMonOverlay", L"NetMon", WS_POPUP, 0, 0, 1, 1, NULL, NULL, hi, NULL);
    if (!g_wnd) return 1;
    ChangeWindowMessageFilterEx(g_wnd, g_msgTaskbarCreated, MSGFLT_ALLOW, NULL);

    g_hidden = TRUE;
    PickInterface();
    g_repickCountdown = 15;
    Sample();
    Reposition(TRUE);
    NotifyRouteChange2(AF_UNSPEC, RouteChangeCb, NULL, FALSE, &g_routeNotify);

    /* re-assert z-order when the taskbar gets activated; detect fullscreen changes */
    hook1 = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, NULL, WinEventCb, 0, 0,
                            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);

    SetCoalescableTimer(g_wnd, TID_TICK, TICK_MS, NULL, 100);
    SetTimer(g_wnd, TID_TRIM, 3000, NULL);

    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (g_pop && msg.message == WM_KEYDOWN && (msg.hwnd == g_pop || IsChild(g_pop, msg.hwnd))) {
            BOOL ctrl = GetKeyState(VK_CONTROL) < 0;
            if (msg.wParam == VK_F5) { RefreshPopup(TRUE); continue; }
            if (ctrl && msg.wParam == 'F') { SetFocus(g_search); Edit_SetSel(g_search, 0, -1); continue; }
            if (ctrl && msg.wParam == 'C' && msg.hwnd == g_list) { CopySelection(); continue; }
            if (ctrl && msg.wParam == 'A' && msg.hwnd == g_list) {
                ListView_SetItemState(g_list, -1, LVIS_SELECTED, LVIS_SELECTED);
                continue;
            }
            if (msg.wParam == VK_DOWN && msg.hwnd == g_search && g_nView) {
                SetFocus(g_list);
                ListView_SetItemState(g_list, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                continue;
            }
        }
        if (g_pop && IsDialogMessageW(g_pop, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (hook1) UnhookWinEvent(hook1);
    if (g_routeNotify) CancelMibChangeNotify2(g_routeNotify);
    FreeSurface();
    FreePopupData();
    if (mutex) CloseHandle(mutex);
    return 0;
}
