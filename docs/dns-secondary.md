# Secondary DNS for haic (catalog zones)

A haic `dns-primary` publishes the list of its zones in the catalog zone
`catalog.haic` (RFC 9432). A secondary is configured **once** to follow that
catalog; afterwards zones added or removed on the primary appear on or
disappear from the secondary by themselves. haic needs no access to the
secondary – it only sends NOTIFY to it and compares serials.

Works with BIND 9.18+ (tested with 9.20). Zones the secondary serves for other
primaries (configured by hand or via `rndc addzone`) are not affected.

## 1. TSIG key

Zone transfers are signed with the key `haic-xfr` generated on the primary
(`/etc/bind/keys/haic-xfr.key`). haic never prints it – copy it as root, e.g.:

```sh
# on the primary
cat /etc/bind/keys/haic-xfr.key
```

Store it on the secondary as `/etc/bind/haic-xfr.key` (`root:bind`, mode 640).

## 2. BIND configuration on the secondary

`named.conf.local`:

```
include "/etc/bind/haic-xfr.key";

zone "catalog.haic" {
    type secondary;
    file "/var/cache/bind/catalog.haic.db";
    primaries { <primary-ip> key haic-xfr; };
};
```

inside `options { ... }` (`named.conf.options`):

```
    allow-new-zones yes;
    catalog-zones {
        zone "catalog.haic"
            default-primaries { <primary-ip> key haic-xfr; }
            zone-directory "/var/cache/bind/haic"
            in-memory no;
    };
```

```sh
install -d -o bind -g bind /var/cache/bind/haic
named-checkconf && rndc reconfig
rndc zonestatus catalog.haic
```

If the secondary already serves one of the primary's zones from elsewhere,
remove that zone first – a zone configured by hand takes precedence over the
catalog.

## 3. On the primary (haic)

- `dns_secondary_add <secondary-ip>` – NOTIFY for the catalog and all zones
- `dns_secondary_status` – every zone should be `ok`
- then add the secondary's NS record to the zones (`dns_record_add @ NS ...`)
- port 53 (TCP for transfers) must be open on the primary

## DNSSEC

Signed zones arrive at the secondary already signed, so it needs no keys and
no extra configuration. It must answer over TCP as well as UDP: signed
answers are larger, and CZ.NIC reads the CDNSKEY records of every name
server over TCP before it adds the DS for a .cz domain. If the secondary
falls behind, its CDNSKEY no longer matches the primary's, and the .cz
acceptance period starts over.
