/* The drives pnp has used as code cylinders, remembered by filesystem UUID (drives.c): the interactive mode and
 * PNP Remote's --cylinder both warn when a drive with a known name has a UUID pnp hasn't seen under that name. */
#ifndef PNP_DRIVES_H
#define PNP_DRIVES_H

#include <stddef.h>

/* the UUID of the filesystem holding path into out ("" when it can't be told: not on a block device with one) */
void pnp_drive_uuid(const char *path, char *out, size_t len);
/* 1: label was seen with this uuid; -1: seen, but only with other UUIDs; 0: never seen */
int pnp_drive_known(const char *label, const char *uuid);
/* remembers label with uuid (once): 0, or -1 if it couldn't be written */
int pnp_drive_remember(const char *uuid, const char *label);

#endif
