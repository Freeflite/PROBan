<?php

namespace OPNsense\ProBAN\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\ProBAN\Helper;

/**
 * 0.1.8: the hand-typed "WAN interface device" (wan_if) becomes a mode (Automatic/Manual)
 * plus a list of interfaces.
 *
 * Automatic unless the old setting deliberately pointed somewhere Automatic wouldn't look:
 * an empty or stale device name (the case that left installs silently counting nothing,
 * #14) and a device that is already an internet-facing interface both become Automatic;
 * a device on some other assigned interface stays watched as a Manual pick.
 */
class M0_1_2 extends BaseModelMigration
{
    public function run($model)
    {
        $legacy = trim((string)$model->wan_if);
        $model->wan_mode = 'auto';
        if ($legacy === '') {
            return;
        }
        $config = Config::getInstance()->toArray();
        foreach (Helper::interfaceRows($config['interfaces'] ?? []) as $row) {
            if (in_array($legacy, $row['devices'], true)) {
                if (!$row['auto']) {
                    $model->wan_mode = 'manual';
                    $model->wan_interfaces = $row['name'];
                }
                return;
            }
        }
    }
}
