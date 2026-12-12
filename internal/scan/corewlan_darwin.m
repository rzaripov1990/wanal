#import <Foundation/Foundation.h>
#import <CoreWLAN/CoreWLAN.h>
#import <CoreLocation/CoreLocation.h>
#include <stdlib.h>
#include <string.h>
#include "corewlan_darwin.h"

// Делегат нужен только затем, чтобы менеджер геолокации не падал без него и
// чтобы остановить обновления, как только система показала запрос и выдала первое значение.
@interface WAGeoDelegate : NSObject <CLLocationManagerDelegate>
@end

@implementation WAGeoDelegate
- (void)locationManager:(CLLocationManager *)manager didUpdateLocations:(NSArray<CLLocation *> *)locations {
    [manager stopUpdatingLocation];
}
- (void)locationManager:(CLLocationManager *)manager didFailWithError:(NSError *)error {
    [manager stopUpdatingLocation];
}
@end

static CLLocationManager *waLocationManager = nil;
static WAGeoDelegate *waGeoDelegate = nil;

static char *waJSON(NSDictionary *dict) {
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&err];
    if (data == nil) {
        return strdup("{\"error\":\"json\",\"networks\":[]}");
    }
    char *out = malloc(data.length + 1);
    memcpy(out, data.bytes, data.length);
    out[data.length] = 0;
    return out;
}

int wa_location_status(void) {
    if (![CLLocationManager locationServicesEnabled]) {
        return -1;
    }
    return (int)[CLLocationManager authorizationStatus];
}

void wa_request_location(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (waLocationManager == nil) {
            waGeoDelegate = [[WAGeoDelegate alloc] init];
            waLocationManager = [[CLLocationManager alloc] init];
            waLocationManager.delegate = waGeoDelegate;
        }
        if ([CLLocationManager authorizationStatus] == kCLAuthorizationStatusNotDetermined) {
            [waLocationManager requestWhenInUseAuthorization];
            // На macOS запрос надёжно появляется после первого обращения за местоположением.
            [waLocationManager startUpdatingLocation];
        }
    });
}

static NSString *waStr(NSString *s) { return s ? s : @""; }

char *wa_scan_json(void) {
    @autoreleasepool {
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        out[@"location"] = @(wa_location_status());
        out[@"networks"] = @[];

        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        CWInterface *iface = [client interface];
        if (iface == nil || iface.interfaceName == nil) {
            out[@"error"] = @"no_interface";
            return waJSON(out);
        }
        out[@"adapter"] = waStr(iface.interfaceName);
        if (!iface.powerOn) {
            out[@"error"] = @"no_interface";
            return waJSON(out);
        }

        // Текущее подключение: без разрешения на геолокацию ssid/bssid пусты, но канал и уровень доступны.
        CWChannel *ch = iface.wlanChannel;
        if (ch != nil && iface.rssiValue < 0) {
            out[@"conn"] = @{
                @"ssid": waStr(iface.ssid),
                @"bssid": waStr(iface.bssid),
                @"rssi": @(iface.rssiValue),
                @"noise": @(iface.noiseMeasurement),
                @"channel": @(ch.channelNumber),
                @"band": @((int)ch.channelBand),
                @"width": @((int)ch.channelWidth),
                @"tx_rate": @(iface.transmitRate),
            };
        }

        NSError *err = nil;
        NSSet<CWNetwork *> *nets = [iface scanForNetworksWithName:nil error:&err];
        if (nets == nil) {
            out[@"error"] = err ? waStr(err.localizedDescription) : @"scan_failed";
            out[@"error_code"] = @(err ? (int)err.code : 0);
            return waJSON(out);
        }
        NSMutableArray *list = [NSMutableArray arrayWithCapacity:nets.count];
        for (CWNetwork *n in nets) {
            CWChannel *c = n.wlanChannel;
            if (c == nil) {
                continue;
            }
            NSString *ie = n.informationElementData ? [n.informationElementData base64EncodedStringWithOptions:0] : @"";
            [list addObject:@{
                @"ssid": waStr(n.ssid),
                @"bssid": waStr(n.bssid),
                @"rssi": @(n.rssiValue),
                @"noise": @(n.noiseMeasurement),
                @"channel": @(c.channelNumber),
                @"band": @((int)c.channelBand),
                @"width": @((int)c.channelWidth),
                @"ie": ie,
                @"open": @([n supportsSecurity:kCWSecurityNone]),
            }];
        }
        out[@"networks"] = list;
        return waJSON(out);
    }
}
