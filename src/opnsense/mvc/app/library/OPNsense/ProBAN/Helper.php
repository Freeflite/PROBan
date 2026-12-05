<?php

namespace OPNsense\ProBAN;

/**
 * Shared validation / parsing helpers for ProBAN.
 *
 * Single source of truth for the rules that would otherwise drift between the
 * firewall hook (plugins.inc.d/proban.inc) and the API controllers. The
 * private-target check in particular MUST stay equivalent to
 * proban/rules.py:is_private_target() -- the engine's tamper guard uses the Python
 * one, so every layer has to agree (the canonical cases are pinned in
 * tests/test_engine.py:test_is_private_target).
 */
class Helper
{
    /**
     * True when $ip is a private / reserved / CGNAT address usable as a
     * reflection-safe redirect target: RFC1918, loopback, link-local, IPv6 ULA, and
     * CGNAT 100.64/10 (VPN / Tailscale). Public IPs -> false. Empty / invalid -> false.
     */
    public static function isPrivateTarget($ip)
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        // filter_var does NOT classify CGNAT 100.64/10 as private/reserved, but the
        // engine (and the docs) allow it -- handle it explicitly so all layers agree.
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $l = ip2long($ip);
            if ($l !== false && $l >= ip2long('100.64.0.0') && $l <= ip2long('100.127.255.255')) {
                return true;
            }
        }
        // filter_var returns the IP only when it is PUBLIC -> === false means private/reserved.
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }

    /** IPv4 address types that mean the interface gets its address (and gateway) upstream. */
    const DYNAMIC_V4 = ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'];
    /** IPv6 address types that mean the same; 6rd/6to4 also add a `<name>_stf` tunnel device. */
    const DYNAMIC_V6 = ['dhcp6', 'slaac', '6rd', '6to4'];
    /** Device prefixes of VPN/tunnel interfaces: listed, but never picked automatically. */
    const TUNNEL_PREFIXES = ['wg', 'ovpn', 'ipsec', 'tun', 'gif', 'gre'];
    /** Device prefixes of host-internal interfaces, which never carry internet traffic: not listed. */
    const INTERNAL_PREFIXES = ['lo', 'enc', 'pflog', 'pfsync'];

    /**
     * Describe the assigned interfaces (config.xml <interfaces>, as an array) for the WAN
     * picker: one row per interface with its pf device(s) and whether Automatic mode treats
     * it as internet-facing. An interface is internet-facing when it is enabled, is not a
     * VPN/tunnel, and either is the `wan` assignment, gets its address upstream
     * (DHCP/PPPoE/...; DHCPv6/SLAAC/6rd/6to4), or has an upstream gateway configured.
     * That is the same picture OPNsense uses for its own gateways, so a second WAN
     * (failover, multi-WAN) is picked up too.
     */
    public static function interfaceRows($interfaces)
    {
        $rows = [];
        foreach ((array)$interfaces as $name => $cfg) {
            if (!is_array($cfg) || empty($cfg['if'])) {
                continue;
            }
            $device = (string)$cfg['if'];
            foreach (self::INTERNAL_PREFIXES as $prefix) {
                if (strpos($device, $prefix) === 0) {
                    continue 2;
                }
            }
            $devices = [$device];
            $v4 = (string)($cfg['ipaddr'] ?? '');
            $v6 = (string)($cfg['ipaddrv6'] ?? '');
            if (in_array($v6, ['6rd', '6to4'], true)) {
                $devices[] = $name . '_stf';
            }
            $tunnel = false;
            foreach (self::TUNNEL_PREFIXES as $prefix) {
                if (strpos($device, $prefix) === 0) {
                    $tunnel = true;
                    break;
                }
            }
            $enabled = !empty($cfg['enable']);
            $upstream = $name === 'wan'
                || in_array($v4, self::DYNAMIC_V4, true)
                || in_array($v6, self::DYNAMIC_V6, true)
                || !empty($cfg['gateway'])
                || !empty($cfg['gatewayv6']);
            $rows[] = [
                'name' => (string)$name,
                'descr' => (string)($cfg['descr'] ?? '') !== '' ? (string)$cfg['descr'] : strtoupper((string)$name),
                'device' => $device,
                'devices' => $devices,
                'enabled' => $enabled,
                'auto' => $enabled && !$tunnel && $upstream,
            ];
        }
        return $rows;
    }

    /**
     * The interface names ProBAN watches: Automatic mode = every internet-facing interface
     * (see interfaceRows), Manual mode = the ones picked in Settings that still exist.
     */
    public static function watchedNames($general, $interfaces)
    {
        $rows = self::interfaceRows($interfaces);
        if (((string)($general['wan_mode'] ?? 'auto')) === 'manual') {
            $picked = preg_split('/[,\s]+/', (string)($general['wan_interfaces'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
            $known = array_column($rows, 'name');
            return array_values(array_filter($picked, function ($name) use ($known) {
                return in_array($name, $known, true);
            }));
        }
        return array_values(array_column(array_filter($rows, function ($row) {
            return $row['auto'];
        }), 'name'));
    }

    /**
     * What the engine reads to know where to look in the filter log (wan.json): the mode,
     * the watched interfaces and their devices, plus every assigned interface so the
     * engine can name the one blocked traffic actually arrives on.
     */
    public static function wanWatch($general, $interfaces)
    {
        $watched = self::watchedNames($general, $interfaces);
        $devices = [];
        $all = [];
        foreach (self::interfaceRows($interfaces) as $row) {
            foreach ($row['devices'] as $device) {
                $all[] = ['name' => $row['name'], 'descr' => $row['descr'], 'device' => $device];
                if (in_array($row['name'], $watched, true)) {
                    $devices[] = $device;
                }
            }
        }
        return [
            'mode' => ((string)($general['wan_mode'] ?? 'auto')) === 'manual' ? 'manual' : 'auto',
            'interfaces' => $watched,
            'devices' => array_values(array_unique($devices)),
            'all' => $all,
        ];
    }

    /**
     * Parse a "22,23 443" port string into a de-duplicated, ordered list of valid
     * ints (1-65535). Rejected tokens are appended to &$invalid for error reporting.
     */
    public static function parsePorts($raw, &$invalid = null)
    {
        $invalid = [];
        $seen = [];
        foreach (preg_split('/[,\s]+/', (string)$raw, -1, PREG_SPLIT_NO_EMPTY) as $p) {
            if (ctype_digit($p) && (int)$p >= 1 && (int)$p <= 65535) {
                $seen[(int)$p] = true;
            } else {
                $invalid[] = $p;
            }
        }
        return array_keys($seen);
    }

    /**
     * Parse a duration like "30d", "1y 2d", "2h" (or a bare seconds integer) into
     * seconds. Mirrors the JS parseDur() in the dashboard and rules used by the
     * engine. Unrecognized input -> 0.
     */
    public static function parseDuration($s)
    {
        $s = strtolower(trim((string)$s));
        $mul = ["y" => 31536000, "d" => 86400, "h" => 3600, "m" => 60, "s" => 1];
        $tot = 0;
        $matched = false;
        if (preg_match_all('/(\d+)\s*([ydhms])/', $s, $m, PREG_SET_ORDER)) {
            foreach ($m as $x) {
                $tot += (int)$x[1] * $mul[$x[2]];
                $matched = true;
            }
        }
        if (!$matched && ctype_digit($s)) {
            $tot = (int)$s;
        }
        return $tot;
    }
}
