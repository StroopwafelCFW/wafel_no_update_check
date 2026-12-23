#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wafel/dynamic.h>
#include <wafel/ios_dynamic.h>
#include <wafel/utils.h>
#include <wafel/patch.h>
#include <wafel/trampoline.h>

// Make every installed title count as up to date (IOSU 5.5.x, fw.elf).
// Details: docs/title_version_list.md.
//
// IOS-MCP keeps /vol/system_slc/security/versions.bin, a hash table
// title id -> { u16 launched; u16 latest; } plus a header word (the version
// of the stored tagaya list):
//   launched (Versions_Get flag 2): highest version ever launched, recorded by
//            Versions_CheckLaunch (0x05021158). On retail a launch of a lower
//            version fails with 0xfffbffad. NIM also reports
//            "needs update" when installed < launched (e217efb0).
//   latest   (flag 4): latest version from the tagaya version list, which NIM
//            downloads and stores through /dev/mcp async 0x72. NIM's update
//            task builder (e217ec68) offers an update when latest > installed.
// Both values are read back through /dev/mcp ioctl 0x74
// (MCP_Ioctl74_VersionsGet, 0x050211e0).
//
// Hooks:
//  A  both BLs to Versions_CheckLaunch return 0: launches never fail on the
//     record (and the record is no longer raised).
//  B  BL MCP_Ioctl74_VersionsGet in the /dev/mcp dispatcher: after the
//     original runs, the launched and latest fields of the reply are zeroed,
//     so every reader (NIM, or PPC) sees "nothing newer than installed".
//     The list version (+0x0c) is left alone so NIM's list sync still works.

#define UPTODATE_DEBUG 1

#define ADDR_CHECKLAUNCH_CALL_49 0x0501dd56 // in MCP_Ioctl49_PrepareLaunch
#define ADDR_CHECKLAUNCH_CALL_4F 0x0501eb60 // in MCP_Ioctl4F_SetNextLaunch
#define ADDR_IOCTL74_CALL        0x050267e4 // in the /dev/mcp ioctl dispatcher

#define VERSIONS_GET_REPLY_SIZE 0x18

// Thumb sites may be only 2-byte aligned: read them as two u16 (see
// docs/stroopwafel_plugin_api.md, alignment pitfall).
static int expect_bl_t(uintptr_t addr, u16 hi, u16 lo)
{
    const u16 *p = (const u16 *)ios_elf_vaddr_to_paddr(addr);
    if (p[0] != hi || p[1] != lo) {
        debug_printf("uptodate: %08X is %04X %04X, expected %04X %04X\n",
                     addr, p[0], p[1], hi, lo);
        return 0;
    }
    return 1;
}

// A: replaces Versions_CheckLaunch(tid_hi, tid_lo, version).
static int uptodate_check_launch(u32 tid_hi, u32 tid_lo, u32 version, u32 r3,
                                 int (*org)(u32, u32, u32))
{
    (void)r3; (void)org;
#if UPTODATE_DEBUG
    debug_printf("uptodate: launch check %08x-%08x v%u skipped\n",
                 tid_hi, tid_lo, version);
#else
    (void)tid_hi; (void)tid_lo; (void)version;
#endif
    return 0;
}

// B: wraps MCP_Ioctl74_VersionsGet(request). The request is MCP's IPC
// message; +0x28/+0x2c = input buffer/size, +0x30/+0x34 = output buffer/size.
// Input  { u32 tid_hi, tid_lo, flags; ... }
// Output { ...; +0x0c u32 list_version; +0x10 u32 launched; +0x14 u32 latest }
static int uptodate_versions_get(u8 *req, u32 r1, u32 r2, u32 r3,
                                 int (*org)(u8 *))
{
    (void)r1; (void)r2; (void)r3;
    int ret = org(req);
    if (ret != 0)
        return ret;

    u8 *out = *(u8 **)(req + 0x30);
    u32 out_len = *(u32 *)(req + 0x34);
    if (!out || out_len != VERSIONS_GET_REPLY_SIZE)
        return ret;

#if UPTODATE_DEBUG
    const u32 *in = *(const u32 **)(req + 0x28);
    u32 launched = *(u32 *)(out + 0x10), latest = *(u32 *)(out + 0x14);
    if (in && (in[2] & 6) && (launched || latest))
        debug_printf("uptodate: versions %08x-%08x launched %u latest %u -> 0\n",
                     in[0], in[1], launched, latest);
#endif
    *(u32 *)(out + 0x10) = 0;
    *(u32 *)(out + 0x14) = 0;
    return ret;
}

__attribute__((target("arm")))
void kern_main()
{
    debug_printf("uptodate: kern_main %p\n", kern_main);

    // Check all sites first so a different firmware gets no half patch.
    if (!expect_bl_t(ADDR_CHECKLAUNCH_CALL_49, 0xf003, 0xf9ff) ||
        !expect_bl_t(ADDR_CHECKLAUNCH_CALL_4F, 0xf002, 0xfafa) ||
        !expect_bl_t(ADDR_IOCTL74_CALL, 0xf7fa, 0xfcfc)) {
        debug_printf("uptodate: unexpected firmware, plugin disabled\n");
        return;
    }

    trampoline_t_blreplace(ADDR_CHECKLAUNCH_CALL_49, uptodate_check_launch);
    trampoline_t_blreplace(ADDR_CHECKLAUNCH_CALL_4F, uptodate_check_launch);
    trampoline_t_blreplace(ADDR_IOCTL74_CALL, uptodate_versions_get);
    debug_printf("uptodate: hooks installed\n");
}

void mcp_main()
{
}
