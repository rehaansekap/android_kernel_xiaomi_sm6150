/* QCOM DRM fourcc shim: use Bionic's drm_fourcc.h and add the QCOM modifiers
 * and panel mode flags that Bionic's mainline headers lack. */
#include_next <drm/drm_fourcc.h>

#ifndef DRM_FORMAT_MOD_VENDOR_QCOM
#define DRM_FORMAT_MOD_VENDOR_QCOM 0x05
#endif
#ifndef DRM_FORMAT_MOD_QCOM_COMPRESSED
#define DRM_FORMAT_MOD_QCOM_COMPRESSED fourcc_mod_code(QCOM, 1)
#endif
#ifndef DRM_FORMAT_MOD_QCOM_DX
#define DRM_FORMAT_MOD_QCOM_DX fourcc_mod_code(QCOM, 0x2)
#endif
#ifndef DRM_FORMAT_MOD_QCOM_TIGHT
#define DRM_FORMAT_MOD_QCOM_TIGHT fourcc_mod_code(QCOM, 0x4)
#endif
#ifndef DRM_FORMAT_MOD_QCOM_TILE
#define DRM_FORMAT_MOD_QCOM_TILE fourcc_mod_code(QCOM, 0x8)
#endif
#ifndef DRM_MODE_FLAG_VID_MODE_PANEL
#define DRM_MODE_FLAG_VID_MODE_PANEL (1<<29)
#endif
#ifndef DRM_MODE_FLAG_CMD_MODE_PANEL
#define DRM_MODE_FLAG_CMD_MODE_PANEL (1<<30)
#endif
