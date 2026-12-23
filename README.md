# wafel_up_to_date (`5noupchk.ipx`)

Makes every installed title count as up to date, whatever `/vol/system_slc/security/versions.bin` says.
Background, addresses and data flow: [../docs/title_version_list.md](../docs/title_version_list.md).

Status: **static analysis only, not tested on hardware.** Firmware 5.5.x. The plugin checks its three hook sites and does nothing on other firmware.

## What it does

All hooks are in IOS-MCP and installed from `kern_main`:

| Site | Hook | Effect |
|---|---|---|
| 0x0501dd56, 0x0501eb60 (`BL Versions_CheckLaunch`) | returns 0 | a title whose installed version is lower than the highest version ever launched still launches (retail fails with `0xfffbffad` otherwise) |
| 0x050267e4 (`BL MCP_Ioctl74_VersionsGet`) | zeroes reply `+0x10` (launched) and `+0x14` (latest from the tagaya list) | NIM, and anything else that reads versions through `/dev/mcp` 0x74, sees no newer version: no update offer, no auto-update task |

## Side effects

- Game updates are no longer offered or auto-downloaded by the system. Remove the plugin to update normally.
- versions.bin isn't modified; the plugin only changes what readers see. Records are no longer raised on launch.

## Build

```
STROOPWAFEL_ROOT=/home/jan/wiiu/stroopwafel DEVKITARM=/opt/devkitpro/devkitARM make
```

Copy `5noupchk.ipx` to `sd:/wiiu/ios_plugins/`. `UPTODATE_DEBUG` (default 1) logs each skipped launch check and each zeroed version reply. The log needs a debug-printf plugin (`5debug`) or `01scrlog`.

## Hardware test checklist

- [ ] Log shows `uptodate: hooks installed`.
- [ ] A game with an update on the server that isn't installed: no "update available" prompt on launch, no auto-update.
- [ ] A downgraded game (installed version lower than before) launches.
- [ ] Without the plugin: stock behaviour.
