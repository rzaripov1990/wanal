#ifndef WANAL_COREWLAN_DARWIN_H
#define WANAL_COREWLAN_DARWIN_H

// wa_scan_json сканирует эфир через CoreWLAN и возвращает JSON (см. darwinjson.go).
// Строку нужно освободить через free().
char *wa_scan_json(void);

// wa_location_status возвращает CLAuthorizationStatus:
// 0 — не запрошено, 1 — ограничено, 2 — отказано, 3 — всегда, 4 — при использовании;
// -1 — службы геолокации выключены в системе.
int wa_location_status(void);

// wa_request_location запрашивает доступ к геолокации (нужен для SSID/BSSID на macOS 14+).
// Безопасно вызывать повторно и из любого потока.
void wa_request_location(void);

#endif
