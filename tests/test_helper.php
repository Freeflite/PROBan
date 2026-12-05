<?php

// Tests for the WAN-interface logic in Helper (Settings -> WAN interfaces): which assigned
// interfaces Automatic mode treats as internet-facing, what Manual mode watches, and the
// wan.json the firewall hook hands the engine. Run: php tests/test_helper.php

require __DIR__ . '/../src/opnsense/mvc/app/library/OPNsense/ProBAN/Helper.php';

use OPNsense\ProBAN\Helper;

$failures = 0;

function check($label, $actual, $expected)
{
    global $failures;
    if ($actual === $expected) {
        echo "ok   $label\n";
        return;
    }
    $failures++;
    echo "FAIL $label\n  expected: " . json_encode($expected) . "\n  actual:   " . json_encode($actual) . "\n";
}

// A home box: PPPoE WAN, LAN, a DHCP failover uplink, a statically routed second uplink,
// a DMZ, a disabled spare, a WireGuard interface with a gateway, and a 6rd WAN.
$interfaces = [
    'wan' => ['if' => 'pppoe0', 'enable' => '1', 'ipaddr' => 'pppoe', 'descr' => 'WAN'],
    'lan' => ['if' => 'igc1', 'enable' => '1', 'ipaddr' => '192.168.1.1', 'ipaddrv6' => 'track6', 'descr' => 'LAN'],
    'opt1' => ['if' => 'ue0', 'enable' => '1', 'ipaddr' => 'dhcp', 'descr' => 'Starlink'],
    'opt2' => ['if' => 'igc2', 'enable' => '1', 'ipaddr' => '198.51.100.2', 'gateway' => 'UPLINK2_GW'],
    'opt3' => ['if' => 'vlan0.66', 'enable' => '1', 'ipaddr' => '10.66.66.1', 'descr' => 'DMZ'],
    'opt4' => ['if' => 'igc3', 'ipaddr' => 'dhcp', 'descr' => 'Spare'],
    'opt5' => ['if' => 'wg0', 'enable' => '1', 'ipaddr' => '10.10.10.1', 'gateway' => 'WG_GW', 'descr' => 'WG_VPN'],
    'opt6' => ['if' => 'igc4', 'enable' => '1', 'ipaddr' => 'dhcp', 'ipaddrv6' => '6rd', 'descr' => 'Fiber'],
    'lo0' => ['if' => 'lo0', 'enable' => '1', 'ipaddr' => '127.0.0.1', 'descr' => 'Loopback'],
    'broken' => ['enable' => '1', 'descr' => 'No device'],
];

$rows = [];
foreach (Helper::interfaceRows($interfaces) as $row) {
    $rows[$row['name']] = $row;
}
check('rows skip loopback and interfaces without a device', array_keys($rows),
      ['wan', 'lan', 'opt1', 'opt2', 'opt3', 'opt4', 'opt5', 'opt6']);
check('VPN interfaces are listed but never picked automatically', $rows['opt5']['auto'], false);
check('automatic picks every internet-facing interface',
      array_keys(array_filter($rows, function ($row) { return $row['auto']; })),
      ['wan', 'opt1', 'opt2', 'opt6']);
check('6rd adds the stf tunnel device', $rows['opt6']['devices'], ['igc4', 'opt6_stf']);
check('description falls back to the interface name', $rows['opt2']['descr'], 'OPT2');
check('disabled interfaces are listed but not picked', [$rows['opt4']['enabled'], $rows['opt4']['auto']], [false, false]);
check('a plain IPv6 dynamic WAN counts',
      Helper::interfaceRows(['opt9' => ['if' => 'igc9', 'enable' => '1', 'ipaddrv6' => 'dhcp6']])[0]['auto'], true);

check('automatic is the default mode', Helper::watchedNames([], $interfaces), ['wan', 'opt1', 'opt2', 'opt6']);
check('manual watches only existing picks',
      Helper::watchedNames(['wan_mode' => 'manual', 'wan_interfaces' => 'opt3,gone,wan'], $interfaces), ['opt3', 'wan']);
check('manual with nothing picked watches nothing',
      Helper::watchedNames(['wan_mode' => 'manual', 'wan_interfaces' => ''], $interfaces), []);

$watch = Helper::wanWatch(['wan_mode' => 'auto'], $interfaces);
check('wan.json lists the watched devices', [$watch['mode'], $watch['interfaces'], $watch['devices']],
      ['auto', ['wan', 'opt1', 'opt2', 'opt6'], ['pppoe0', 'ue0', 'igc2', 'igc4', 'opt6_stf']]);
check('wan.json names every device for the warning', $watch['all'][1],
      ['name' => 'lan', 'descr' => 'LAN', 'device' => 'igc1']);
check('wan.json in manual mode', Helper::wanWatch(['wan_mode' => 'manual', 'wan_interfaces' => 'opt3'], $interfaces)['devices'],
      ['vlan0.66']);
check('no interfaces at all', Helper::wanWatch([], [])['devices'], []);

if ($failures) {
    echo "$failures failure(s)\n";
    exit(1);
}
echo "all passed\n";
