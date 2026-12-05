// ProBAN dashboard -- settings modal: load current config, live-preview notes, validate, save.
window.PROBAN = window.PROBAN || {};
PROBAN.settings = (function () {
    var fmt = PROBAN.fmt, api = PROBAN.api, validate = PROBAN.validate, T = PROBAN.T || {};
    var pbTip = '', pbTports = '';   // last-loaded tarpit target/ports (fallback when the field is blank)
    var wanRows = [], wanPicks = [];  // assigned interfaces from the API; the Manual picks in this dialog

    function wanMode() { return $('input[name=pbWanMode]:checked').val() === 'manual' ? 'manual' : 'auto'; }
    function wanAuto() { return wanRows.filter(function (row) { return row.auto; }).map(function (row) { return row.name; }); }
    // One row per assigned interface: tick box (live in Manual, showing Automatic's choice
    // otherwise), name + device + tags, blocked internet traffic seen on it, and whether
    // the running engine is watching it right now.
    function renderWan() {
        var manual = wanMode() === 'manual', $body = $('#pbWanTable tbody').empty();
        var now = Math.floor(Date.now() / 1000);
        $('#pbWanHelp').text(manual ? T.wanManualHelp : T.wanAutoHelp);
        if (!wanRows.length) {
            $body.append($('<tr>').append($('<td colspan="4" class="text-muted">').text(T.wanNoneAssigned)));
            return;
        }
        wanRows.forEach(function (row) {
            var checked = manual ? wanPicks.indexOf(row.name) >= 0 : row.auto;
            var $box = $('<input type="checkbox" class="pb-wan-pick">').prop('checked', checked).prop('disabled', !manual).attr('data-name', row.name);
            var $name = $('<td>').append($('<b>').text(row.descr), ' ', $('<span class="text-muted">').text(row.device));
            if (row.auto) $name.append(' ', $('<span class="label label-info">').text(T.wanFacing));
            if (!row.enabled) $name.append(' ', $('<span class="label label-default">').text(T.wanDisabled));
            var activity = row.blocked_hour > 0 ? T.wanHour.replace('%N%', row.blocked_hour) : T.wanNone;
            if (row.last_blocked) activity += ' · ' + T.wanLast.replace('%T%', fmt.fmtDur(Math.max(1, now - row.last_blocked)));
            var $now = $('<td>');
            if (row.engine) $now.append($('<span class="label label-success">').text(T.wanWatching));
            $body.append($('<tr>').toggleClass('text-muted', !row.enabled).append($('<td>').append($box), $name, $('<td>').text(activity), $now));
        });
    }
    function loadWan(d) {
        wanPicks = (d.wan_interfaces || []).slice();
        $('input[name=pbWanMode][value=' + (d.wan_mode === 'manual' ? 'manual' : 'auto') + ']').prop('checked', true);
        wanRows = [];
        $('#pbWanTable tbody').empty().append($('<tr>').append($('<td colspan="4" class="text-muted">').text('…')));
        api.wanInterfaces(function (r) { wanRows = (r && r.interfaces) || []; renderWan(); });
    }

    function updateActionUI() { $('#pbTarpitCfg').toggle($('input[name=pbAction]:checked').val() === 'tarpit'); }
    function updateEnforceWarn() { $('#pbEnforceWarn').toggle($('#pbEnforce').prop('checked') && $('#pbEnabled').prop('checked')); }
    function updateDecayNote() { var a = parseFloat($('#pbDecayAmt').val()) || 1, i = parseFloat($('#pbDecayInt').val()) || 1; var rate = (a / i); $('#pbDecayNote').text(T.decayNote.replace('%RATE%', rate.toFixed(2)).replace('%DUR%', fmt.fmtDur((fmt.parseDur($('#pbMaxBan').val()) / a) * i))); }
    function updateBhUI() { $('#pbBhCfg').toggle($('input[name=pbPostMax]:checked').val() === 'blackhole'); updateBhNote(); }
    function updateSuriUI() { $('#pbSuriPriorityCfg').toggle($('#pbSuriPriority').prop('checked')); }
    function updatePortscanUI() { $('#pbPortscanCfg').toggle($('#pbDetectPortscan').prop('checked')); }
    function updateV6RotationUI() { $('#pbV6RotationCfg').toggle($('#pbDetectV6Rotation').prop('checked')); }
    function updateBhNote() { if ($('input[name=pbPostMax]:checked').val() !== 'blackhole') { $('#pbBhNote').text(''); return; } var h = parseInt($('#pbBhHours').val(), 10) || 0, d = fmt.parseDur($('#pbBhDecay').val()) || 0; $('#pbBhNote').text(h && d ? T.bhNote.replace('%H%', h).replace('%AMT%', fmt.fmtDur(d)).replace('%TOTAL%', fmt.fmtDur(h * d)) : ''); }

    function open() {
        $('#pbSaveMsg').text('');
        api.settingsGet(function (d) {
            if (!d) return;
            $('#pbEnabled').prop('checked', d.enabled != 0);
            $('#pbEnforce').prop('checked', d.dry_run == 0);
            $('#pbGrace').val(d.grace_hits || 1);
            $('#pbStep').val(d.step_secs || 30);
            $('#pbMult').val(d.multiplier || 1.5);
            $('#pbMaxBan').val(fmt.fmtDur(d.max_ban_secs || 2592000));
            $('#pbDecayAmt').val(d.decay_amount || 30);
            $('#pbDecayInt').val(d.decay_interval || 60);
            $('#pbEventRet').val(d.event_retention_days != null ? d.event_retention_days : 14);
            $('#pbAmnesia').val(d.offender_amnesia_days != null ? d.offender_amnesia_days : 30);
            $('#pbHideExpired').prop('checked', d.hide_expired == 1);
            $('#pbTimeSource').val(d.time_source === 'browser' ? 'browser' : 'firewall');
            $('#pbDemoMode').prop('checked', d.demo_mode == 1);
            $('#pbAllow').val((d.allowlist || []).join('\n'));
            $('#pbSrcFw').prop('checked', !d.sources || d.sources.firewall != 0);
            $('#pbSrcSuri').prop('checked', !d.sources || d.sources.suricata != 0);
            $('#pbDetectSyn').prop('checked', d.detect_syn != 0);
            $('#pbDetectUdp').prop('checked', d.detect_udp == 1);
            $('#pbDetectTcpScan').prop('checked', d.detect_tcp_scan == 1);
            $('#pbDetectTcpInvalid').prop('checked', d.detect_tcp_invalid == 1);
            $('#pbDetectPortscan').prop('checked', d.detect_portscan == 1);
            $('#pbDetectV6Rotation').prop('checked', d.detect_v6_rotation == 1);
            $('#pbV6RotationSources').val(d.v6_rotation_sources || 8);
            $('#pbV6RotationHits').val(d.v6_rotation_hits || 40);
            $('#pbV6RotationWindow').val(d.v6_rotation_window || 300);
            $('#pbV6RotationMinimum').val(d.v6_rotation_secs || 600);
            $('#pbPortscanThreshold').val(d.portscan_threshold || 10);
            $('#pbPortscanWindow').val(d.portscan_window || 60);
            $('#pbScanThreshold').val(d.scan_threshold || 5);
            $('#pbScanWindow').val(d.scan_window || 60);
            $('#pbSuriPriority').prop('checked', d.suricata_priority == 1);
            $('#pbSuriSeverity').val(d.suricata_priority_severity || 1);
            $('#pbSuriMinimum').val(d.suricata_priority_secs || 1800);
            $('#pbSuriSids').val(d.suricata_priority_sids || '');
            pbTip = d.tarpit_ip || ''; pbTports = (d.tarpit_ports != null ? d.tarpit_ports : '');
            loadWan(d);
            $('#pbProtPorts').val(d.protected_ports || '');
            $('input[name=pbAction][value=' + ((d.action === 'tarpit') ? 'tarpit' : 'drop') + ']').prop('checked', true);
            $('#pbTipIn').val(pbTip); $('#pbTportIn').val(pbTports);
            $('#pbTip6In').val(d.tarpit_ip6 || ''); $('#pbV6Agg').val(d.v6_aggregate != null ? d.v6_aggregate : 4);
            $('input[name=pbPostMax][value=' + ((d.post_max_action === 'blackhole') ? 'blackhole' : 'hold') + ']').prop('checked', true);
            $('#pbBhHours').val(d.blackhole_hours || 12);
            $('#pbBhDecay').val(fmt.fmtDur(d.blackhole_decay || 7200));
            updateActionUI(); updateEnforceWarn(); updateDecayNote(); updateBhUI(); updateSuriUI(); updatePortscanUI(); updateV6RotationUI();
            $('#pbSettings').modal('show');
        });
    }
    function save() {
        if (($('input[name=pbAction]:checked').val() === 'tarpit')) {
            var tip = $('#pbTipIn').val().trim();
            if (!tip) { $('#pbSaveMsg').text(T.needIp); return; }
            if (!validate.isPrivateIp(tip)) { $('#pbSaveMsg').text(T.notPrivate); return; }
        }
        if (wanMode() === 'manual' && !wanPicks.length) { $('#pbSaveMsg').text(T.wanPickOne); return; }
        var tip6 = $('#pbTip6In').val().trim();
        if (tip6 && !validate.isPrivateIp(tip6)) { $('#pbSaveMsg').text(T.notPrivate); return; }
        var v6agg = parseInt($('#pbV6Agg').val(), 10); if (isNaN(v6agg)) v6agg = 4;
        if (fmt.parseDur($('#pbMaxBan').val()) < 60) { $('#pbSaveMsg').text(T.maxBanMin); return; }
        var allow = $('#pbAllow').val().split('\n').map(function (x) { return x.trim(); }).filter(function (x) { return x; });
        var payload = {
            enabled: $('#pbEnabled').prop('checked') ? 1 : 0,
            dry_run: $('#pbEnforce').prop('checked') ? 0 : 1,
            grace_hits: parseInt($('#pbGrace').val(), 10) || 1,
            step_secs: parseInt($('#pbStep').val(), 10) || 30,
            multiplier: parseFloat($('#pbMult').val()) || 1.5,
            max_ban: $('#pbMaxBan').val(),
            decay_amount: parseInt($('#pbDecayAmt').val(), 10) || 30,
            decay_interval: parseInt($('#pbDecayInt').val(), 10) || 60,
            event_retention_days: parseInt($('#pbEventRet').val(), 10),
            offender_amnesia_days: parseInt($('#pbAmnesia').val(), 10),
            hide_expired: $('#pbHideExpired').prop('checked') ? 1 : 0,
            time_source: ($('#pbTimeSource').val() === 'browser') ? 'browser' : 'firewall',
            demo_mode: $('#pbDemoMode').prop('checked') ? 1 : 0,
            allowlist: allow,
            src_firewall: $('#pbSrcFw').prop('checked') ? 1 : 0,
            src_suricata: $('#pbSrcSuri').prop('checked') ? 1 : 0,
            detect_syn: $('#pbDetectSyn').prop('checked') ? 1 : 0,
            detect_udp: $('#pbDetectUdp').prop('checked') ? 1 : 0,
            detect_tcp_scan: $('#pbDetectTcpScan').prop('checked') ? 1 : 0,
            detect_tcp_invalid: $('#pbDetectTcpInvalid').prop('checked') ? 1 : 0,
            detect_portscan: $('#pbDetectPortscan').prop('checked') ? 1 : 0,
            detect_v6_rotation: $('#pbDetectV6Rotation').prop('checked') ? 1 : 0,
            v6_rotation_sources: parseInt($('#pbV6RotationSources').val(), 10) || 8,
            v6_rotation_hits: Math.max(parseInt($('#pbV6RotationSources').val(), 10) || 8, parseInt($('#pbV6RotationHits').val(), 10) || 40),
            v6_rotation_window: parseInt($('#pbV6RotationWindow').val(), 10) || 300,
            v6_rotation_secs: parseInt($('#pbV6RotationMinimum').val(), 10) || 600,
            portscan_threshold: parseInt($('#pbPortscanThreshold').val(), 10) || 10,
            portscan_window: parseInt($('#pbPortscanWindow').val(), 10) || 60,
            scan_threshold: parseInt($('#pbScanThreshold').val(), 10) || 5,
            scan_window: parseInt($('#pbScanWindow').val(), 10) || 60,
            suricata_priority: $('#pbSuriPriority').prop('checked') ? 1 : 0,
            suricata_priority_severity: parseInt($('#pbSuriSeverity').val(), 10) || 1,
            suricata_priority_secs: parseInt($('#pbSuriMinimum').val(), 10) || 1800,
            suricata_priority_sids: $('#pbSuriSids').val().trim(),
            wan_mode: wanMode(),
            wan_interfaces: wanMode() === 'manual' ? wanPicks : [],
            protected_ports: $('#pbProtPorts').val().trim(),
            action: ($('input[name=pbAction]:checked').val() === 'tarpit') ? 'tarpit' : 'drop',
            tarpit_ip: $('#pbTipIn').val().trim() || pbTip,
            tarpit_ports: $('#pbTportIn').val().trim(),
            tarpit_ip6: tip6,
            v6_aggregate: v6agg,
            post_max_action: $('input[name=pbPostMax]:checked').val() || 'hold',
            blackhole_hours: parseInt($('#pbBhHours').val(), 10) || 12,
            blackhole_decay: $('#pbBhDecay').val().trim() || '2h'
        };
        // clear in-flight feedback: spinner + "Saving…", and blur so the button doesn't
        // linger in the pressed/focused look. Always restored on completion (ajaxCall's
        // callback fires on success AND error), so it can't get stuck "down".
        var $btn = $('#pbSaveBtn'), label = $btn.html();
        $('#pbSaveMsg').text('');
        $btn.prop('disabled', true).blur().html('<i class="fa fa-spinner fa-spin"></i> ' + (T.saving || 'Saving…'));
        api.settingsSet(payload, function (d) {
            $btn.prop('disabled', false).html(label);
            if (d && d.status === 'ok') {
                $('#pbSettings').modal('hide'); PROBAN.dashboard.load();
            } else {
                $('#pbSaveMsg').text(T.saveFailed + ': ' + ((d && d.msg) || T.unknown));
            }
        });
    }
    function init() {
        $(document).on('change', 'input[name=pbAction]', updateActionUI);
        $('#pbEnforce,#pbEnabled').on('change', updateEnforceWarn);
        $('#pbDecayAmt,#pbDecayInt,#pbMaxBan').on('input', updateDecayNote);
        $(document).on('change', 'input[name=pbPostMax]', updateBhUI);
        $('#pbBhHours,#pbBhDecay').on('input', updateBhNote);
        $('#pbSuriPriority').on('change', updateSuriUI);
        $('#pbDetectPortscan').on('change', updatePortscanUI);
        $('#pbDetectV6Rotation').on('change', updateV6RotationUI);
        $('#pbSettingsBtn').on('click', open);
        // Switching to Manual starts from what Automatic picked, so it's an edit, not a blank slate.
        $(document).on('change', 'input[name=pbWanMode]', function () {
            if (wanMode() === 'manual' && !wanPicks.length) wanPicks = wanAuto();
            renderWan();
        });
        $(document).on('change', '.pb-wan-pick', function () {
            var name = $(this).attr('data-name');
            wanPicks = wanPicks.filter(function (x) { return x !== name; });
            if ($(this).prop('checked')) wanPicks.push(name);
        });
        $('#pbSaveBtn').on('click', save);
        // Enabling demo mode requires an explicit acknowledgement. Checking the box
        // pops the modal; confirming keeps it checked, cancelling reverts it. (The
        // setting isn't persisted until Save -- this just gates the intent.)
        var demoAckConfirmed = false;
        $('#pbDemoMode').on('change', function () {
            if ($(this).prop('checked')) { demoAckConfirmed = false; $('#pbDemoAck').modal('show'); }
        });
        $('#pbDemoAckOk').on('click', function () { demoAckConfirmed = true; $('#pbDemoAck').modal('hide'); });
        $('#pbDemoAck').on('hidden.bs.modal', function () {
            if (!demoAckConfirmed) $('#pbDemoMode').prop('checked', false);
        });
    }
    return {init: init, open: open, save: save};
})();
