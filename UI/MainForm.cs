using System.IO;
using System.Text.RegularExpressions;
using GermGuardianTray.Ble;
using GermGuardianTray.Protocol;
using GermGuardianTray.Settings;

namespace GermGuardianTray.UI;

public sealed class MainForm : Form
{
    private readonly BleScanner _scanner = new();
    private readonly Dictionary<ulong, DiscoveredDevice> _devicesByAddress = [];
    private readonly HashSet<ulong> _devicesInPairingMode = [];

    /// <summary>
    /// The one purifier we're currently connected to / driving. Everything about a live BLE
    /// connection + auth/CRAM session + command send/recover now lives on this class; MainForm
    /// is just its host + the shared multi-device discovery catalog. Null until the first
    /// (auto-)connect. Switching devices tears this down and builds a fresh one (see
    /// <see cref="SwitchActiveDeviceAsync"/>).
    /// </summary>
    private GuardianDeviceSession? _activeSession;

    private readonly DeviceNameStore _deviceNameStore = new();
    private readonly AppSettingsStore _appSettings = new();
    private readonly Dictionary<string, ReportHostForm> _openReports = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// One physical purifier advertises several simultaneous, independent BLE identities
    /// (addresses) at once - a connectable GATT one, plus non-connectable beacon-only ones
    /// for pairing/presence. The phone app's native SDK correlates these into one logical
    /// device via <c>getNearbyJm1s</c>; this dictionary is our equivalent, keyed by the JM1
    /// unique ID decoded from whichever advertisement carries it (see
    /// <see cref="UpdateCorrelatedGuardianDevices"/>).
    /// </summary>
    private readonly Dictionary<string, CorrelatedGuardianDevice> _guardianDevices = [];
    private bool _autoConnectInProgress;
    /// <summary>Blocks discovery auto-connect while the KEY-BLE probe owns the link.
    /// Without this, a mid-probe disconnect triggers MainForm to auto-connect a second
    /// session and dispose the probe's GATT objects (seen 2026-07-24 as ObjectDisposedException).</summary>
    private bool _keyBleProbeInProgress;
    /// <summary>Last BLE address we successfully used for a known JM1 — survives probe teardown
    /// so a second probe attempt does not show "No connectable unit" with an empty catalog.</summary>
    private ulong? _lastKnownConnectableAddress;

    private sealed class CorrelatedGuardianDevice
    {
        public required string Jm1Id { get; init; }
        public ulong? ConnectableAddress { get; set; }
        public short BestRssi { get; set; } = short.MinValue;
        public DateTimeOffset LastSeen { get; set; }
        public bool PairingBeaconSeen { get; set; }

        /// <summary>The device-unique JM1 service UUID as seen in the raw BLE advertisement
        /// itself (not from post-connect GATT service enumeration - see
        /// <see cref="MainForm.UpdateCorrelatedGuardianDevices"/>). This is the reliable source
        /// for IoTS masterUUID: the advertisement only ever carries the device-unique service,
        /// never the generic template one that also lives on the GATT server, so unlike
        /// post-connect discovery it isn't subject to Windows' Bluetooth service cache
        /// sometimes only returning the generic one.</summary>
        public Guid? AdvertisedServiceUuid { get; set; }

        /// <summary>
        /// True once this JM1 ID has been seen advertising the BwGateway pairing beacon
        /// specifically (<see cref="PairingBeaconUuidBwGateway"/>), as opposed to just any
        /// pairing beacon. A single physical purifier can advertise a second, separate BLE
        /// identity for a companion BwGateway chip (see README.md "Two physical JM1 devices
        /// may be nearby") - it connects fine at the BLE/GATT level (looks "online") but the
        /// app has no key for it and it isn't the thing that moves air, so it must never be
        /// offered as a selectable device or auto-connect target. Positive-signal only: never
        /// set true just because we lack other info about a device (that would incorrectly
        /// hide a genuinely new, not-yet-paired second Purifier too).
        /// </summary>
        public bool IsConfirmedGateway { get; set; }

        /// <summary>
        /// Last moment this JM1 ID was seen advertising the PURIFIER-specific pairing beacon
        /// (<see cref="PairingBeaconUuidPurifier"/>). Unlike <see cref="PairingBeaconSeen"/>
        /// (sticky forever), this is used to gate the "Pair a new device" flow to "the Link
        /// button is being held RIGHT NOW" - a stale/old sighting doesn't count. See
        /// <see cref="MainForm.PurifierBeaconRecencyWindow"/> for the freshness threshold.
        /// </summary>
        public DateTimeOffset? LastPurifierBeaconSeenUtc { get; set; }
    }

    // Devices tab
    private readonly ListView _deviceList = new() { Dock = DockStyle.Fill };
    private readonly ListView _guardianDeviceList = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
    private readonly Button _scanButton = new() { Text = "Start Scan", AutoSize = true };
    private readonly Button _connectButton = new() { Text = "Connect", Enabled = false, AutoSize = true };
    private readonly Button _connectGuardianButton = new() { Text = "Connect to this Guardian device", Enabled = false, AutoSize = true };
    private readonly Label _connectionStatusLabel = new() { AutoSize = true, Text = "Not connected", Padding = new Padding(6, 6, 0, 0) };
    private readonly TextBox _deviceFilterBox = new() { Width = 220, PlaceholderText = "filter by name or UUID..." };
    private readonly CheckBox _likelyOnlyCheck = new()
    {
        Text = "Only show likely Hubea/JM1 devices (UUID contains 3BE6-1801)",
        AutoSize = true,
        Checked = true,
    };
    private readonly CheckBox _autoConnectCheck = new()
    {
        Text = "Auto-connect as soon as a Guardian device is found (like the phone app)",
        AutoSize = true,
        Checked = true,
    };

    // Diagnostics tab
    private readonly TreeView _gattTree = new() { Dock = DockStyle.Fill };
    private readonly Button _subscribeButton = new() { Text = "Subscribe (Notify)", Enabled = false, AutoSize = true };
    private readonly Button _readButton = new() { Text = "Read", Enabled = false, AutoSize = true };
    private readonly Button _writeButton = new() { Text = "Write hex", Enabled = false, AutoSize = true };
    private readonly TextBox _writeHexBox = new() { Width = 200, PlaceholderText = "e.g. 04 00 02 80" };
    private readonly TextBox _log = new()
    {
        Multiline = true,
        ReadOnly = true,
        Dock = DockStyle.Fill,
        ScrollBars = ScrollBars.Vertical,
        Font = new Font(FontFamily.GenericMonospace, 9),
    };

    // Dashboard / Status tab (phone-app layout; filled from live DEVICE_STATUS frames)
    private readonly DashboardPanel _dashboard = new();
    private readonly Label _statusSummary = new() { AutoSize = true, Text = "No status decoded yet." };

    // Diagnostics tab (pin buttons)
    private readonly Button _pinPairingCharButton = new() { Text = "Pin selected as PAIRING char", Enabled = false, AutoSize = true };
    private readonly Button _pinDataCharButton = new() { Text = "Pin selected as DATA/COMMAND char", Enabled = false, AutoSize = true };
    private readonly Label _pinnedCharsLabel = new() { AutoSize = true, Text = "Pairing char: (none)   Data char: (none)" };

    public MainForm()
    {
        try
        {
            RotateSessionLogs();
            File.WriteAllText(LogFilePath, $"=== Session started {DateTime.Now:yyyy-MM-dd HH:mm:ss} ==={Environment.NewLine}");
        }
        catch
        {
            // Best-effort - never let file logging break the app.
        }

        Text = "GermGuardian Control";
        // Font AutoScale was shrinking ClientSize (~2/3 on this DPI). Lock pixels.
        AutoScaleMode = AutoScaleMode.None;
        StartPosition = FormStartPosition.CenterScreen;

        var tabs = new TabControl { Dock = DockStyle.Fill };
        var devicesTab = BuildDevicesTab();
        // Dashboard tab starts empty - _dashboard itself lives in _contentHost by default
        // (simple view) and only gets reparented in here when advanced mode is toggled on
        // (see ShowSimpleView/ShowAdvancedView). A TabControl always renders its header strip
        // once it has pages, so the only way to show "no tabs at all" is to not host the
        // TabControl in the default view in the first place.
        var dashboardTab = new TabPage("Dashboard");
        var diagnosticsTab = BuildDiagnosticsTab();
        var statusTab = BuildStatusTab();
        tabs.TabPages.Add(devicesTab);
        tabs.TabPages.Add(dashboardTab);
        tabs.TabPages.Add(diagnosticsTab);
        tabs.TabPages.Add(statusTab);

        _tabs = tabs;
        _dashboardTab = dashboardTab;
        _devicesTab = devicesTab;
        _diagnosticsTab = diagnosticsTab;
        _statusTab = statusTab;

        Controls.Add(_contentHost);
        ShowSimpleView();
        ApplyChromeTheme();

        _dashboard.GearMenuRequested += () =>
        {
            UiInvoke(() =>
            {
                PushSettingsToDashboard();
                _dashboard.OpenSettingsPanel();
            });
            return Task.CompletedTask;
        };
        _dashboard.SettingsRequested += () =>
        {
            UiInvoke(() =>
            {
                PushSettingsToDashboard();
                Text = "GermGuardian Settings";
            });
            return Task.CompletedTask;
        };
        _dashboard.SettingsClosed += () =>
        {
            UiInvoke(() => Text = "GermGuardian Control");
            return Task.CompletedTask;
        };
        _dashboard.ThemeChanged += theme =>
        {
            UiInvoke(() =>
            {
                _appSettings.Theme = theme;
                ApplyChromeTheme();
                PushSettingsToDashboard();
            });
            return Task.CompletedTask;
        };
        _dashboard.PollingChanged += seconds =>
        {
            UiInvoke(() =>
            {
                _appSettings.PollingSeconds = seconds;
                if (_activeSession is { } s)
                    s.StatusPollIntervalSeconds = _appSettings.PollingSeconds;
                PushSettingsToDashboard();
            });
            return Task.CompletedTask;
        };
        _dashboard.ShowLocalKeyRequested += () => { UiInvoke(ShowLocalKeyDialog); return Task.CompletedTask; };
        _dashboard.OpenReportRequested += report => { UiInvoke(() => OpenReportWindow(report)); return Task.CompletedTask; };
        _dashboard.DeviceNameChanged += newName => { UiInvoke(() => RenameActiveDevice(newName)); return Task.CompletedTask; };
        _dashboard.AddOrRecoverDeviceRequested += () => AddOrRecoverDeviceFlowAsync();
        _dashboard.DeviceSelected += jm1Id => SwitchActiveDeviceAsync(jm1Id);

        // NOTE: all four handlers mirror the phone app's data-plane model (confirmed from
        // its disassembly + guardian.js): send ONE SET_DATA, wait for the 0xEF DataResponse,
        // update the UI optimistically, and DO NOT issue a Get Status afterwards. A separate
        // 5s background poll (OnKeepAliveTick) reconciles real state — exactly like the
        // phone's getStatus() timer. The old SET+GetStatus-per-click doubled BLE traffic and
        // is what made the MCU go silent and lock the UI.
        // Every control tap sends the WHOLE desired state as one bundled SET_DATA, exactly
        // like the phone's control.html setDeviceStatus → Purifier.setStatus. We build the
        // full desired state from the last known status with just the tapped field changed,
        // then trust the SET_DATA success response (no per-command verify/reapply/recover —
        // the phone has none; a 5s status poll reconciles the UI).
        _dashboard.PowerRequested += on => RunDashboardCommandAsync(() =>
            _activeSession is { } s
                ? s.SetStatusLikePhoneAsync(s.PatchStatus(power: on), on ? "Power On" : "Power Off")
                : Task.FromResult(false));
        _dashboard.UvRequested += on => RunDashboardCommandAsync(() =>
            _activeSession is { } s
                ? s.SetStatusLikePhoneAsync(s.PatchStatus(power: true, uv: on), on ? "UV On" : "UV Off")
                : Task.FromResult(false));
        _dashboard.TimerRequested += hours => RunDashboardCommandAsync(() =>
            _activeSession is { } s
                ? s.SetStatusLikePhoneAsync(s.PatchStatus(power: true, timer: hours), hours == 0 ? "Timer Off" : $"Timer {hours}h")
                : Task.FromResult(false));
        _dashboard.SpeedRequested += (auto, wind) => RunDashboardCommandAsync(() =>
        {
            if (_activeSession is not { } s) return Task.FromResult(false);
            if (auto)
                return s.SetStatusLikePhoneAsync(s.PatchStatus(power: true, auto: true), "Auto");
            var level = wind ?? 1;
            return s.SetStatusLikePhoneAsync(s.PatchStatus(power: true, auto: false, wind: level), $"Set Speed {level}");
        });
        _dashboard.ContentSizeReported += (contentHeight, viewportWidth, viewportHeight) =>
            FitWindowToDashboard(contentHeight, viewportWidth, viewportHeight);

        _scanner.DeviceUpdated += OnDeviceUpdated;
        _scanner.ScanError += OnScanError;

        // Size after the handle exists so AutoScale/DPI can't shrink the constructor sizes.
        // No real viewport reading yet on this first call - FitWindowToDashboard falls back
        // to a DPI-based estimate until the page reports its actual CSS viewport size.
        Load += (_, _) =>
        {
            FitWindowToDashboard(phoneContentHeight: 1000, viewportWidth: 0, viewportHeight: 0);
            PushSettingsToDashboard();
        };

        // Don't seed a fake phone snapshot — it showed Timer=0 while the purifier still had
        // 1h from a prior session, which looked like the app was "out of sync".
        // hasPairedDevice=false whenever nothing actually works yet, so a brand-new user (or
        // one whose only pairing attempt so far failed - see HasAnyPairedDevice) sees
        // "No Devices Found" + a nudge toward Settings instead of the generic "waiting for
        // status" message that implies a device that just hasn't spoken yet.
        _dashboard.ApplyEmpty(HasAnyPairedDevice());

        Shown += (_, _) => StartScanning();

        FormClosing += (_, e) =>
        {
            // Minimize to tray instead of exiting, unless the app is actually quitting.
            if (e.CloseReason == CloseReason.UserClosing && !_isExiting)
            {
                e.Cancel = true;
                Hide();
            }
        };
    }

    private bool _isExiting;
    public void PrepareExit() => _isExiting = true;

    private DateTimeOffset _nextDashboardClick = DateTimeOffset.MinValue;
    private TabControl? _tabs;
    private TabPage? _dashboardTab;
    private TabPage? _devicesTab;
    private TabPage? _diagnosticsTab;
    private TabPage? _statusTab;
    private int _lastFitPhoneHeight = -1;
    private bool _windowSizeLocked;

    /// <summary>Dashboard-only by default; the other four tabs (Devices/Diagnostics/Status/
    /// Control) are debug/dev surfaces reached through the gear icon, not shown day-to-day.</summary>
    private readonly Panel _contentHost = new() { Dock = DockStyle.Fill };
    private bool _advancedMode;

    /// <summary>Simple view: no TabControl at all (a TabControl always renders its header
    /// strip once it has any pages, so hiding chrome down to "just Dashboard" means not
    /// hosting the TabControl here in the first place) - just the bare Dashboard control.</summary>
    private void ShowSimpleView()
    {
        _advancedMode = false;
        _contentHost.Controls.Clear();
        if (_dashboardTab is not null && _dashboard.Parent == _dashboardTab)
            _dashboardTab.Controls.Remove(_dashboard);
        _contentHost.Controls.Add(_dashboard);
        _windowSizeLocked = false; // chrome changed - allow one more re-fit at the new (zero) chrome size
        _lastFitPhoneHeight = -1;
    }

    /// <summary>Advanced view: the full five-tab TabControl, Dashboard included, selecting
    /// <paramref name="selectTab"/> (or Dashboard if none given).</summary>
    private void ShowAdvancedView(TabPage? selectTab = null)
    {
        _advancedMode = true;
        _contentHost.Controls.Clear();
        if (_dashboardTab is not null && !_dashboardTab.Controls.Contains(_dashboard))
            _dashboardTab.Controls.Add(_dashboard);
        if (_tabs is not null)
        {
            _contentHost.Controls.Add(_tabs);
            _tabs.SelectedTab = selectTab ?? _dashboardTab;
        }
        _windowSizeLocked = false;
        _lastFitPhoneHeight = -1;
    }

    private void ShowGearMenu()
    {
        // Legacy path kept for emergencies; normal UX is the in-dashboard Settings panel.
        PushSettingsToDashboard();
        _dashboard.OpenSettingsPanel();
    }

    private void PushSettingsToDashboard()
    {
        var jm1 = _activeSession?.Jm1Id ?? _deviceNameStore.LastActiveJm1Id;
        string? label = null;
        var hasKey = false;
        if (jm1 is { Length: > 0 })
        {
            label = _deviceNameStore.GetOrCreate(jm1).Name;
            hasKey = _deviceNameStore.GetLocalKey(jm1) is not null
                     || GuardianDeviceSession.IsKnownDevice(jm1)
                     || _activeSession?.LocalKey is not null;
        }
        _dashboard.ApplySettings(
            _appSettings.Theme,
            _appSettings.EffectiveTheme,
            _appSettings.PollingSeconds,
            hasKey,
            label);
        _dashboard.ApplyTheme(_appSettings.Theme, _appSettings.EffectiveTheme);
    }

    private void ApplyChromeTheme()
    {
        var light = _appSettings.EffectiveTheme == AppSettingsStore.ThemeLight;
        BackColor = light ? Color.FromArgb(245, 245, 245) : Color.Black;
        _contentHost.BackColor = BackColor;
        _dashboard.BackColor = BackColor;
        _dashboard.ApplyTheme(_appSettings.Theme, _appSettings.EffectiveTheme);
    }

    private void ShowLocalKeyDialog()
    {
        var jm1 = _activeSession?.Jm1Id ?? _deviceNameStore.LastActiveJm1Id;
        if (jm1 is null)
        {
            MessageBox.Show(this, "No active device.", "LocalKey", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        byte[]? key = _activeSession?.LocalKey
            ?? _deviceNameStore.GetLocalKey(jm1)
            ?? GuardianDeviceSession.TryGetKnownKey(jm1);
        if (key is null || key.Length == 0)
        {
            MessageBox.Show(this,
                "No localKey stored for this device yet.\nUse Pair / Recover localKey first.",
                "LocalKey", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var b64 = Convert.ToBase64String(key);
        var hex = Convert.ToHexString(key);
        try { Clipboard.SetText(b64); } catch { /* ignore */ }
        MessageBox.Show(this,
            $"{_deviceNameStore.GetOrCreate(jm1).Name} ({jm1})\n\nBase64 (copied):\n{b64}\n\nHex:\n{hex}",
            "Device LocalKey", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void OpenReportWindow(string report)
    {
        var page = GetHomeForReport(report);
        if (page is null) return;

        var title = report.ToLowerInvariant() switch
        {
            "devices" => "Devices",
            "diagnostics" => "Diagnostics",
            "status" => "Status",
            _ => report,
        };

        if (_openReports.TryGetValue(report, out var existing) && !existing.IsDisposed)
        {
            existing.Activate();
            return;
        }

        // Same tab already hosted elsewhere — focus that window.
        foreach (var kv in _openReports.ToList())
        {
            if (!kv.Value.IsDisposed && GetHomeForReport(kv.Key) == page)
            {
                kv.Value.Activate();
                return;
            }
        }

        if (page.Controls.Count == 0)
        {
            MessageBox.Show(this, "That report is unavailable right now.", title,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        Size? size = report.ToLowerInvariant() switch
        {
            "devices" => new Size(1840, 720),
            "diagnostics" => new Size(1280, 820),
            "status" => new Size(960, 236),
            _ => null,
        };
        var form = new ReportHostForm(title, page, size);
        _openReports[report] = form;
        form.FormClosed += (_, _) => _openReports.Remove(report);
        form.Show(this);
    }

    private TabPage? GetHomeForReport(string report) => report.ToLowerInvariant() switch
    {
        "devices" => _devicesTab,
        "diagnostics" => _diagnosticsTab,
        "status" => _statusTab,
        _ => null,
    };

    /// <summary>True for a device that should ever be offered as selectable/controllable -
    /// excludes anything confirmed as a BwGateway
    /// (<see cref="CorrelatedGuardianDevice.IsConfirmedGateway"/>) and, as a practical fallback
    /// for devices we haven't seen a pairing beacon for, anything with no known key at all -
    /// either the hardcoded dev/test entry (<see cref="GuardianDeviceSession.IsKnownDevice"/>)
    /// or one established via "Pair a new device" and persisted in
    /// <see cref="_deviceNameStore"/>. See README.md "Two physical JM1 devices may be nearby"
    /// for why a single physical purifier can advertise a second, unrelated BLE identity that
    /// connects fine (looks "online") but isn't the thing that moves air.</summary>
    private bool IsSelectableGuardianDevice(CorrelatedGuardianDevice g) =>
        !g.IsConfirmedGateway &&
        (GuardianDeviceSession.IsKnownDevice(g.Jm1Id) || _deviceNameStore.GetLocalKey(g.Jm1Id) is not null);

    /// <summary>True once at least one device has an actually-usable localKey - as opposed to
    /// merely having a record in <see cref="_deviceNameStore"/> at all. A failed "Add / recover
    /// device" attempt can still save a resolved masterUUID for a device it never got a key
    /// for, so "has any record" is the wrong signal for whether the empty-state dashboard should
    /// still be nudging the user toward Settings.</summary>
    private bool HasAnyPairedDevice() =>
        _deviceNameStore.All().Any(d => !string.IsNullOrEmpty(d.Record.LocalKeyBase64));

    /// <summary>Inline rename from the Settings panel's "Device Name" field - no dialog, just
    /// persist + refresh the dropdown/settings hint to match.</summary>
    private void RenameActiveDevice(string newName)
    {
        if (_activeSession?.Jm1Id is not { } jm1Id)
        {
            AppendLog("Rename: no active device to rename.");
            return;
        }
        _deviceNameStore.Rename(jm1Id, newName);
        RefreshDeviceDropdown();
        PushSettingsToDashboard();
    }

    /// <summary>Pushes the current device catalog + active selection to the dashboard's
    /// top-bar dropdown. Assigns stable default names ("GermGuardian #N") for any device seen
    /// for the first time. See <see cref="IsSelectableGuardianDevice"/> for the filter.
    ///
    /// Sourced from the union of live-scan devices and every paired device in
    /// <see cref="_deviceNameStore"/>, not <see cref="_guardianDevices"/> alone - many BLE
    /// peripherals (this purifier included, empirically) stop advertising once connected, so a
    /// scan restart (StartScanning clears <see cref="_guardianDevices"/> - e.g. at the top of
    /// "Add / recover device") can leave the live-scan list permanently missing whichever unit
    /// is actively connected right now, since it'll never be re-discovered while claimed.</summary>
    private void RefreshDeviceDropdown()
    {
        var liveIds = _guardianDevices.Values.Where(IsSelectableGuardianDevice).Select(g => g.Jm1Id);
        var pairedIds = _deviceNameStore.All()
            .Where(d => !string.IsNullOrEmpty(d.Record.LocalKeyBase64))
            .Select(d => d.Jm1Id);
        var list = liveIds.Concat(pairedIds).Distinct()
            .Select(id => (Id: id, Record: _deviceNameStore.GetOrCreate(id)))
            .OrderBy(x => x.Record.Number)
            .Select(x => (x.Id, x.Record.Name))
            .ToList();
        _dashboard.SetDevices(list, _activeSession?.Jm1Id);
    }

    /// <summary>How fresh a Purifier-beacon sighting must be to count as "Link is being held
    /// right now" for the "Pair a new device" safety gate - beacon-only advertisements arrive
    /// roughly every second while held, so a few seconds of slack tolerates scan gaps without
    /// letting a stale, long-past sighting count.</summary>
    private static readonly TimeSpan PurifierBeaconRecencyWindow = TimeSpan.FromSeconds(8);

    /// <summary>
    /// "Add / recover device" entry point (gear menu) - the single unified action that used to
    /// be two separate buttons ("Pair a new device" and "Recover localKey"). Mirrors the
    /// vendor's own single <c>_registerDevice</c> flow: it never asks the user whether their
    /// device already has a key or not, it just tries to recover one and falls back to minting
    /// a new one. See <see cref="GuardianDeviceSession.EstablishLocalKeyAsync"/> for the
    /// underlying sequence and safety gate.
    ///
    /// Candidate selection prefers whichever connectable Guardian device is CURRENTLY
    /// advertising the Purifier pairing beacon (Link held right now - see
    /// <see cref="PurifierBeaconRecencyWindow"/>), falling back to the active/last-known device
    /// so this also works as "just re-recover my already-working device's key."
    /// <paramref name="allowGenerateNew"/> passed to EstablishLocalKeyAsync is computed from
    /// whether this JM1 ID has ANY key known to this app before the attempt even starts -
    /// that's what makes offering this as one button safe: for an already-known device it can
    /// only ever read/verify, never write.
    /// </summary>
    /// <summary>Picks which correlated device "Add / recover device" should target, preferring
    /// whichever is CURRENTLY advertising the Purifier-specific pairing beacon (see
    /// <see cref="PurifierBeaconRecencyWindow"/>), then the active/last-known device, then any
    /// other connectable non-gateway candidate as a last resort. Re-run right before the actual
    /// key-establish call (not just once up front) - a Purifier and its companion BwGateway chip
    /// can both look identical (connectable, not yet confirmed either way) for the first second
    /// or two of a scan, and <see cref="CorrelatedGuardianDevice.IsConfirmedGateway"/> only
    /// flips once its beacon is actually seen. Snapshotting the candidate once, before the
    /// confirmation dialog the user has to read and click through, risks locking in whichever
    /// device happened to be discovered first even after the scanner has since figured out that
    /// one was the gateway - re-running it right before use lets those extra seconds count.</summary>
    private (CorrelatedGuardianDevice? Candidate, bool BeaconSeen) SelectAddOrRecoverCandidate()
    {
        var now = DateTimeOffset.UtcNow;
        var beaconCandidate = _guardianDevices.Values.FirstOrDefault(g =>
            g.ConnectableAddress is not null &&
            !g.IsConfirmedGateway &&
            g.LastPurifierBeaconSeenUtc is { } seen && now - seen <= PurifierBeaconRecencyWindow);

        CorrelatedGuardianDevice? candidate = beaconCandidate;
        if (candidate is null)
        {
            var jm1Fallback = _activeSession?.Jm1Id ?? _deviceNameStore.LastActiveJm1Id;
            if (jm1Fallback is not null &&
                _guardianDevices.TryGetValue(jm1Fallback, out var g) &&
                g.ConnectableAddress is not null &&
                !g.IsConfirmedGateway)
            {
                candidate = g;
            }
            else
            {
                candidate = _guardianDevices.Values.FirstOrDefault(g =>
                    g.ConnectableAddress is not null && !g.IsConfirmedGateway);
            }
        }

        return (candidate, beaconCandidate is not null);
    }

    private async Task AddOrRecoverDeviceFlowAsync()
    {
        const string title = "Add / recover device";

        if (_scanButton.Text == "Start Scan") StartScanning();

        var (candidate, beaconSeen) = SelectAddOrRecoverCandidate();

        string? jm1Id = candidate?.Jm1Id ?? _activeSession?.Jm1Id ?? _deviceNameStore.LastActiveJm1Id;
        ulong? address = candidate?.ConnectableAddress
            ?? _activeSession?.ConnectedAddress
            ?? _lastKnownConnectableAddress;
        if (jm1Id is null || address is null)
        {
            MessageBox.Show(this,
                "No connectable GermGuardian unit is known yet.\n\n" +
                "Start a scan / connect once so we have its address, then try again while holding Link.",
                title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _lastKnownConnectableAddress = address;
        var alreadyKnown = GuardianDeviceSession.IsKnownDevice(jm1Id) || _deviceNameStore.GetLocalKey(jm1Id) is not null;

        var confirmed = ConfirmActionDialog.Show(this,
            "Hold the Link button on the purifier until it flashes green - that means pairing " +
            "mode is on, so you can let go. Then click Scan.",
            title, acceptText: "Scan", cancelText: "Cancel",
            darkTitleBar: _appSettings.EffectiveTheme == AppSettingsStore.ThemeDark,
            icon: beaconSeen ? MessageBoxIcon.Question : MessageBoxIcon.Warning);
        if (!confirmed) return;

        _keyBleProbeInProgress = true;
        (byte[] Key, bool WasNewlyGenerated)? result = null;
        // Not persisted until the whole flow succeeds (see below) - a failed attempt must leave
        // devices.json exactly as it was, not a half-finished record with a masterUUID but no
        // key, which is what made the dropdown/settings show a device name for a unit that
        // still can't actually be controlled.
        string? pendingMasterUuid = null;
        try
        {
            if (_activeSession is { } active)
            {
                await active.TeardownAsync("KEY-ESTABLISH starting");
                active.Dispose();
                _activeSession = null;
            }

            AppendLog("KEY-ESTABLISH: waiting 4s for purifier session to settle after teardown...");
            await Task.Delay(4000);

            // Re-pick now, not just once before the confirm dialog: the user just spent several
            // seconds reading/holding Link through that dialog, which is enough time for the
            // scanner to have told a Purifier and its BwGateway companion apart (see
            // SelectAddOrRecoverCandidate's doc comment). Only switch targets if this landed on
            // an actual, different candidate - never downgrade to nothing.
            var (freshCandidate, _) = SelectAddOrRecoverCandidate();
            if (freshCandidate is { } fresh && fresh.Jm1Id != jm1Id)
            {
                AppendLog($"KEY-ESTABLISH: re-checked target after the confirm dialog - switching from {jm1Id} to {fresh.Jm1Id} " +
                          "(scanner has since told the Purifier and its BwGateway companion apart).");
                jm1Id = fresh.Jm1Id;
                address = fresh.ConnectableAddress ?? address;
                alreadyKnown = GuardianDeviceSession.IsKnownDevice(jm1Id) || _deviceNameStore.GetLocalKey(jm1Id) is not null;
                _lastKnownConnectableAddress = address;
            }

            AppendLog($"KEY-ESTABLISH: starting for {jm1Id} (Link held, allowGenerateNew={!alreadyKnown})...");
            using var session = new GuardianDeviceSession(jm1Id) { AutoPairEnabled = false };
            session.LogMessage += msg => UiInvoke(() => AppendLog(msg));

            // Without this, ResolveMasterUuid() falls back to live GATT service discovery,
            // which does not reliably return the device-unique service on every connection (see
            // SwitchActiveDeviceAsync, which has the same injection for the normal control
            // session) - the cloud CRAM getChallenge call rejects the generic template UUID it
            // can land on instead with an HTTP 400. This throwaway session needs the same fix.
            // Kept in-memory only (session.SetKnownMasterUuid) until the flow actually succeeds -
            // see pendingMasterUuid above for why it isn't written to disk here.
            if (_deviceNameStore.GetMasterUuid(jm1Id) is { } persistedMasterUuid)
            {
                session.SetKnownMasterUuid(persistedMasterUuid);
                AppendLog($"KEY-ESTABLISH: loaded a previously-resolved masterUUID for {jm1Id} from settings.");
            }
            else if (_guardianDevices.TryGetValue(jm1Id, out var masterUuidSource) &&
                     masterUuidSource.AdvertisedServiceUuid is { } advertisedUuid)
            {
                pendingMasterUuid = advertisedUuid.ToString("N").ToLowerInvariant();
                session.SetKnownMasterUuid(pendingMasterUuid);
                AppendLog($"KEY-ESTABLISH: derived masterUUID for {jm1Id} from its BLE advertisement (not saved unless this succeeds).");
            }

            result = await session.EstablishLocalKeyAsync(address.Value, allowGenerateNew: !alreadyKnown);
            await session.TeardownAsync("KEY-ESTABLISH finished");

            if (result is null)
            {
                MessageBox.Show(this,
                    "Failed — see the log for KEY-ESTABLISH lines.\n\n" +
                    (alreadyKnown ? "Reconnecting for normal control…" : "Nothing was saved - try again while holding Link."),
                    title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else
            {
                var (key, wasNewlyGenerated) = result.Value;

                // Persist so this device actually works going forward - without this, the
                // recovered/generated key would vanish the moment this throwaway session tears
                // down, and would only ever "work" for the one hardcoded test unit. Key and
                // masterUUID land together, only now that the flow has actually succeeded.
                _deviceNameStore.SetLocalKey(jm1Id, key);
                if (pendingMasterUuid is { } toSave) _deviceNameStore.SetMasterUuid(jm1Id, toSave);
                _deviceNameStore.GetOrCreate(jm1Id);
                RefreshDeviceDropdown();

                var asB64 = Convert.ToBase64String(key);
                var headline = wasNewlyGenerated
                    ? "Paired! Captured and saved a new key for your device."
                    : "Captured your device's key.";
                var known = GuardianDeviceSession.TryGetKnownKey(jm1Id);
                var note = wasNewlyGenerated ? "" :
                    known is not null && known.AsSpan().SequenceEqual(key)
                        ? "\n\nMATCHES known localKey for this device."
                        : known is not null
                            ? $"\n\nDiffers from known localKey ({Convert.ToBase64String(known)})."
                            : "";

                MessageBox.Show(this,
                    $"{headline}\nBase64: {asB64}{note}\n\n{jm1Id} will appear in the device dropdown.\n\n" +
                    "Reconnecting for normal control…",
                    title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }
        finally
        {
            _keyBleProbeInProgress = false;
        }

        // This flow uses a throwaway session; restore the normal authenticated control link -
        // but only if there's actually a working key for this device now (this attempt
        // succeeded) or already was one before we started (a failed re-recover shouldn't lose
        // the still-good old key). A brand-new device whose first-ever pairing attempt just
        // failed has nothing to reconnect to and no business getting a dropdown entry.
        if (result is not null || alreadyKnown)
        {
            AppendLog($"KEY-ESTABLISH: restoring control session for {jm1Id}...");
            await Task.Delay(2000);
            await SwitchActiveDeviceAsync(jm1Id);
        }
        else
        {
            _dashboard.ApplyEmpty(HasAnyPairedDevice());
        }
    }

    /// <summary>
    /// BLE-only key probe (gear menu): cloud CRAM + f012/f011, no IoTS decrypt.
    /// </summary>
    private async Task ProbeKeyBleOnlyFlowAsync()
    {
        const string title = "Probe key BLE-only";

        // Keep scanning so any pairing-beacon sightings still get logged if Windows hears them.
        if (_scanButton.Text == "Start Scan") StartScanning();

        var now = DateTimeOffset.UtcNow;
        var beaconCandidate = _guardianDevices.Values.FirstOrDefault(g =>
            g.ConnectableAddress is not null &&
            !g.IsConfirmedGateway &&
            g.LastPurifierBeaconSeenUtc is { } seen && now - seen <= PurifierBeaconRecencyWindow);

        // Fall back to the device we're already controlling / last used — same as the phone:
        // findDevices sees the purifier without Link; Link is only needed during registration.
        CorrelatedGuardianDevice? candidate = beaconCandidate;
        if (candidate is null)
        {
            var jm1Fallback = _activeSession?.Jm1Id ?? _deviceNameStore.LastActiveJm1Id;
            if (jm1Fallback is not null &&
                _guardianDevices.TryGetValue(jm1Fallback, out var g) &&
                g.ConnectableAddress is not null &&
                !g.IsConfirmedGateway)
            {
                candidate = g;
            }
            else
            {
                candidate = _guardianDevices.Values.FirstOrDefault(g =>
                    g.ConnectableAddress is not null && !g.IsConfirmedGateway);
            }
        }

        // Live dashboard session / last successful address is enough when the scan catalog is empty.
        string? jm1Id = candidate?.Jm1Id ?? _activeSession?.Jm1Id ?? _deviceNameStore.LastActiveJm1Id;
        ulong? address = candidate?.ConnectableAddress
            ?? _activeSession?.ConnectedAddress
            ?? _lastKnownConnectableAddress;
        if (jm1Id is null || address is null)
        {
            MessageBox.Show(this,
                "No connectable GermGuardian unit is known yet.\n\n" +
                "Start a scan / connect once so we have its address, then try again while holding Link.",
                title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _lastKnownConnectableAddress = address;

        var beaconSeen = beaconCandidate is not null && beaconCandidate.Jm1Id == jm1Id;

        var confirm = MessageBox.Show(this,
            beaconSeen
                ? $"{jm1Id}: Purifier pairing beacon seen (Link held). Proceed with key probe?\n\n" +
                  "Cloud CRAM + f012/f011 read — no key write. Keep holding Link until KEY-BLE finishes."
                : $"{jm1Id}: ready to probe.\n\n" +
                  "This PC's scanner did NOT see the Link pairing beacon (common on Windows, " +
                  "especially while already connected). The phone also finds the unit without that " +
                  "beacon — Link only matters during the key exchange.\n\n" +
                  "Hold Link now (green light flashing), keep holding it, then click Yes.\n\n" +
                  "Cloud CRAM + write f012 / read f011 — no key write to the device.",
            title, MessageBoxButtons.YesNo,
            beaconSeen ? MessageBoxIcon.Question : MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes) return;

        _keyBleProbeInProgress = true;
        try
        {
            if (_activeSession is { } active)
            {
                await active.TeardownAsync("KEY-BLE probe starting");
                active.Dispose();
                _activeSession = null;
            }

            // Prior authenticated session leaves the unit in local-key CRAM phase; reconnecting
            // too fast caused ATT 0x03 on the probe's cloud f005 write (session.log 06:38).
            AppendLog("KEY-BLE: waiting 4s for purifier session to settle after teardown...");
            await Task.Delay(4000);

            AppendLog(beaconSeen
                ? $"KEY-BLE: probe starting for {jm1Id} (pairing beacon seen; cloud CRAM + f012/f011)."
                : $"KEY-BLE: probe starting for {jm1Id} (user-confirmed Link held; cloud CRAM + f012/f011).");
            using var session = new GuardianDeviceSession(jm1Id) { AutoPairEnabled = false };
            session.LogMessage += msg => UiInvoke(() => AppendLog(msg));
            var blob = await session.ProbeLocalKeyBleOnlyAsync(address.Value);
            await session.TeardownAsync("KEY-BLE probe finished");

            if (blob is null)
            {
                MessageBox.Show(this,
                    "BLE probe got no f011 payload — see the log for every ATT result.\n\n" +
                    "Reconnecting for normal control…",
                    title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else
            {
                var known = GuardianDeviceSession.TryGetKnownKey(jm1Id);
                var asB64 = Convert.ToBase64String(blob);
                var note = known is not null && known.AsSpan().SequenceEqual(blob)
                    ? "\n\nThis blob MATCHES the known plaintext localKey for this device."
                    : known is not null
                        ? $"\n\nKnown plaintext localKey is {Convert.ToBase64String(known)} — this blob differs (likely still encrypted, or framing)."
                        : "";

                MessageBox.Show(this,
                    $"Got {blob.Length} byte(s) from f011 (hex in log).\nBase64: {asB64}{note}\n\n" +
                    "Reconnecting for normal control…",
                    title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }
        finally
        {
            _keyBleProbeInProgress = false;
        }

        AppendLog($"KEY-BLE: restoring control session for {jm1Id}...");
        await Task.Delay(2000);
        await SwitchActiveDeviceAsync(jm1Id);
    }

    // ---- Session wiring: subscribe a session's events into MainForm's existing UI-update
    // method bodies, marshaling to the UI thread the same way the rest of the file does. ----

    private void UiInvoke(Action action)
    {
        if (IsHandleCreated && InvokeRequired) BeginInvoke(action);
        else action();
    }

    private void WireSession(GuardianDeviceSession session)
    {
        session.LogMessage += msg => UiInvoke(() => AppendLog(msg));
        session.StatusChanged += (status, note) => UiInvoke(() => OnSessionStatusChanged(status, note));
        session.NoteChanged += text => UiInvoke(() => _dashboard.SetNote(text));
        session.BannerChanged += (text, cls) => UiInvoke(() => _dashboard.SetBanner(text, cls));
        session.BusyChanged += busy => UiInvoke(() => _dashboard.SetBusy(busy));
        session.ControlsEnabledChanged += enabled => UiInvoke(() => _dashboard.SetControlsEnabled(enabled));
        session.DashboardEmptyRequested += () => UiInvoke(() => _dashboard.ApplyEmpty(HasAnyPairedDevice()));
        session.ControlAvailabilityChanged += () => UiInvoke(UpdateControlButtonsEnabled);
        session.ConnectionStatusTextChanged += text => UiInvoke(() => _connectionStatusLabel.Text = text);
        session.RescanRequested += () => UiInvoke(StartScanning);
        session.ServicesDiscovered += services => UiInvoke(() => RebuildGattTree(services));
        session.SwitchToUntriedDeviceRequested += () => SwitchToUntriedDeviceOrGiveUpAsync();
        session.MasterUuidResolved += uuid => UiInvoke(() =>
        {
            _deviceNameStore.SetMasterUuid(session.Jm1Id, uuid);
            AppendLog($"SWITCH: resolved and saved masterUUID for {session.Jm1Id} - future connections won't need to re-derive it live.");
        });
    }

    /// <summary>
    /// Tear down any current session, build a fresh one for <paramref name="jm1Id"/>, wire it
    /// up, reset the tab visuals, and connect. The "which device" catalog lookup stays here;
    /// the connect/auth itself lives on the session.
    /// </summary>
    private async Task SwitchActiveDeviceAsync(string jm1Id)
    {
        if (!_guardianDevices.TryGetValue(jm1Id, out var dev) || dev.ConnectableAddress is not { } address)
        {
            AppendLog($"SWITCH: no connectable address known yet for {jm1Id} — cannot connect.");
            return;
        }

        _lastKnownConnectableAddress = address;

        if (_activeSession is { } existing)
        {
            if (existing.Jm1Id == jm1Id && existing.IsConnected)
            {
                AppendLog($"SWITCH: already active on {jm1Id}.");
                return;
            }
            await existing.TeardownAsync("switching devices");
            existing.Dispose();
            _activeSession = null;
        }

        var session = new GuardianDeviceSession(jm1Id)
        {
            // Both used to be end-user-facing checkboxes in the Control/Diagnostics report
            // tabs; always-on is correct for real operation, so they're no longer optional.
            AutoPairEnabled = true,
            DecodeAspeEnabled = true,
            StatusPollIntervalSeconds = _appSettings.PollingSeconds,
        };
        WireSession(session);
        _activeSession = session;

        // Reset the Dashboard/Diagnostics/Status/Control visuals to a fresh, empty state
        // (mirrors what the constructor does on first connect, now repeatable per device).
        _dashboard.ApplyEmpty(HasAnyPairedDevice());
        _gattTree.Nodes.Clear();
        _statusSummary.Text = "No status decoded yet.";
        UpdateControlButtonsEnabled();

        // Stable numbering + remember this as the last-active device for next launch.
        _deviceNameStore.GetOrCreate(jm1Id);
        _deviceNameStore.LastActiveJm1Id = jm1Id;
        RefreshDeviceDropdown();

        // Load a key established via "Pair a new device" in a prior run, same idea as the
        // hardcoded KnownDeviceKeys entry but for units nobody manually reverse-engineered.
        if (_deviceNameStore.GetLocalKey(jm1Id) is { } persistedKey)
        {
            session.SetLocalKey(persistedKey);
            AppendLog($"SWITCH: loaded a previously-paired local key for {jm1Id} from settings.");
        }

        // Same idea for masterUUID - once resolved with confidence, don't make every future
        // connection depend on live GATT service discovery finding the right service again
        // (see GuardianDeviceSession.ResolveMasterUuid for why that isn't always reliable).
        if (_deviceNameStore.GetMasterUuid(jm1Id) is { } persistedMasterUuid)
        {
            session.SetKnownMasterUuid(persistedMasterUuid);
            AppendLog($"SWITCH: loaded a previously-resolved masterUUID for {jm1Id} from settings.");
        }
        else if (_guardianDevices.TryGetValue(jm1Id, out var correlated) &&
                 correlated.AdvertisedServiceUuid is { } advertisedUuid)
        {
            // First connection ever for this device: no persisted value yet, but we don't have
            // to depend on flaky post-connect GATT discovery either - the scan already saw this
            // device's own advertisement carrying its device-unique service UUID (that's how it
            // got correlated into the picker at all), which is the exact same value masterUUID
            // needs and doesn't share GATT discovery's Windows-cache reliability problem.
            var derivedMasterUuid = advertisedUuid.ToString("N").ToLowerInvariant();
            session.SetKnownMasterUuid(derivedMasterUuid);
            _deviceNameStore.SetMasterUuid(jm1Id, derivedMasterUuid);
            AppendLog($"SWITCH: derived masterUUID for {jm1Id} from its BLE advertisement and saved it.");
        }

        await session.ConnectAsync(address);
    }

    /// <summary>
    /// One dashboard command at a time. Extra clicks are dropped (not queued) so spam
    /// cannot stall the WebView message pump or pile up SET/Get Status on a wedged link.
    /// A short cooldown after each round-trip gives the MCU time to settle — rapid clicks
    /// were timing out, then auto-recovering into a worse ATT 0x03 auth death spiral.
    /// </summary>
    private Task RunDashboardCommandAsync(Func<Task<bool>> action)
    {
        if (_activeSession is null)
        {
            AppendLog("UI: ignored click — not connected (pick the device in the dropdown).");
            _dashboard.SetBusy(false);
            return Task.CompletedTask;
        }
        if ((_activeSession.DashboardCommandBusy) || (_activeSession.RecoverInProgress))
        {
            AppendLog("UI: ignored click — command already in progress (use Recover if stuck).");
            // JS beginCommand() already set busy=true before postMessage; always clear it
            // when we reject so the dashboard cannot stick in Sending… forever.
            _dashboard.SetBusy(false);
            return Task.CompletedTask;
        }
        if (DateTimeOffset.Now < _nextDashboardClick)
        {
            var wait = (_nextDashboardClick - DateTimeOffset.Now).TotalMilliseconds;
            AppendLog($"UI: ignored click — cooldown {wait:F0}ms (device still settling).");
            _dashboard.SetBusy(false);
            return Task.CompletedTask;
        }
        if (_activeSession is { } session) session.DashboardCommandBusy = true;
        // Do NOT call SetBusy(true) here. The dashboard JS already set busy synchronously in
        // beginCommand() before postMessage. A fire-and-forget host setBusy(true) can land
        // AFTER our later setBusy(false) and permanently lock the UI (exactly: one speed
        // click works, second click does nothing, while status polls keep succeeding).
        _ = RunDashboardCommandCoreAsync(action);
        return Task.CompletedTask;
    }

    private async Task RunDashboardCommandCoreAsync(Func<Task<bool>> action)
    {
        var ok = false;
        try
        {
            // Hard cap so a wedged WriteAsync can never leave controls disabled forever.
            // Covers one SET (~15s) or SET + recover + reapply (~40s).
            var work = action();
            var done = await Task.WhenAny(work, Task.Delay(60_000));
            if (done != work)
            {
                AppendLog("UI: command watchdog — 60s with no completion; unlocking controls.");
                ok = false;
            }
            else
            {
                ok = await work;
            }
        }
        catch (Exception ex)
        {
            AppendLog($"UI: command failed ({FormatException(ex)})");
        }
        finally
        {
            // Phone app has NO per-command cooldown — the next SET can start as soon as the
            // previous transaction's response arrives (~58ms in captures). The busy gate
            // already prevents overlap, which is all the phone enforces (CONNECTION_BUSY).
            // Only hold briefly after a failure so we don't instantly re-hammer a busy MCU.
            var cooldownMs = ok ? 0 : 1200;
            if (cooldownMs > 0)
            {
                _nextDashboardClick = DateTimeOffset.Now.AddMilliseconds(cooldownMs);
                try { await Task.Delay(cooldownMs); }
                catch { /* ignore */ }
            }
            // Await the clear so it cannot be overtaken by a stale setBusy(true), and so
            // DashboardCommandBusy stays true until the WebView is actually clickable again.
            if (!(_activeSession?.RecoverInProgress ?? false))
                await _dashboard.SetBusyAsync(false);
            if (_activeSession is { } session) session.DashboardCommandBusy = false;
        }
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        // Re-assert the Dashboard tab after the handle exists (constructor selection can be
        // reset during handle creation / DPI scaling) - only meaningful in advanced mode, since
        // simple mode never hosts the TabControl at all.
        if (_advancedMode && _tabs is not null && _dashboardTab is not null)
            _tabs.SelectedTab = _dashboardTab;
    }

    /// <summary>
    /// Size the form so the phone-width Dashboard fits with no scroll and no extra black band.
    /// </summary>
    private void FitWindowToDashboard(int phoneContentHeight, int viewportWidth, int viewportHeight)
    {
        // The phone layout is fixed - nothing in it should legitimately change height once
        // a real (non-placeholder) measurement has been applied (the one thing that used to,
        // the busy/error note, now reserves its own space via CSS min-height). Lock the window
        // at that point instead of chasing every status poll: no more resizing itself just
        // because a transient message appeared or cleared at the bottom.
        if (_windowSizeLocked)
            return;

        // Sane floor only to avoid a degenerate tiny window before any real measurement
        // arrives - real reported heights are trusted as-is, not padded up to a "phone-tall"
        // minimum (that used to inflate the window well past the actual content).
        const int minPhoneCss = 400;
        // A little slack below the reported content height so the last row (Speed buttons)
        // never sits flush against the window edge, even if the reported height is exact.
        const int bottomBreathingRoomCss = 8;
        // Must match .phone { width: ... } in Assets/dashboard/index.html.
        const int phoneContentWidth = 458;
        var contentCss = Math.Max(phoneContentHeight, minPhoneCss) + bottomBreathingRoomCss;
        if (Math.Abs(contentCss - _lastFitPhoneHeight) < 8)
            return;
        _lastFitPhoneHeight = contentCss;

        // WebView2's CSS px space does not map 1:1 to the WinForms units used to size the
        // control under non-100% display scaling (confirmed on this machine: DeviceDpi=144,
        // i.e. 150% scaling). Work out the actual ratio from what we gave the control vs.
        // what the page measured its own CSS viewport as. Apply the same correction to BOTH
        // axes — previously only height was scaled, which left the window ~50% too narrow in
        // CSS space (phone 710 clipped inside a ~474 CSS viewport) and wider than the phone
        // screenshot in WinForms DIP space.
        var dpiScale = DeviceDpi / 96.0;
        var scaleY = (viewportHeight > 0 && _dashboard.Height > 0)
            ? (double)_dashboard.Height / viewportHeight
            : dpiScale;
        var scaleX = (viewportWidth > 0 && _dashboard.Width > 0)
            ? (double)_dashboard.Width / viewportWidth
            : dpiScale;
        var neededContentWidth = (int)Math.Ceiling(phoneContentWidth * scaleX);
        var neededContentHeight = (int)Math.Ceiling(contentCss * scaleY);

        // TabControl insets the page content by its own border/tab-strip on all sides; measure
        // it instead of guessing so the window hugs the phone content with no black bands and
        // no clipped bottom row. Simple mode hosts the Dashboard bare in _contentHost (a plain
        // Panel) with no such inset, so chrome is zero there.
        var chrome = Size.Empty;
        if (_advancedMode && _tabs is { Width: > 0, Height: > 0 } tabs)
        {
            var display = tabs.DisplayRectangle;
            chrome = new Size(tabs.Width - display.Width, tabs.Height - display.Height);
        }
        var target = new Size(neededContentWidth + chrome.Width, neededContentHeight + chrome.Height);
        AppendLog($"FIT: reportedHeight={phoneContentHeight} viewport={viewportWidth}x{viewportHeight} scaleX={scaleX:F2} scaleY={scaleY:F2} needed={neededContentWidth}x{neededContentHeight} chrome={chrome} target={target}");

        // A real WebView2 measurement (as opposed to the initial bootstrap guess before the
        // page has loaded) means every element that can affect height already has its final
        // content - safe to lock here so the window can never resize again, by us or by
        // dragging the frame.
        var locking = viewportHeight > 0;

        void Apply()
        {
            MinimumSize = new Size(target.Width, target.Height);
            if (locking)
            {
                MaximumSize = new Size(target.Width, target.Height);
                MaximizeBox = false; // maximizing would just clamp to the same size and look broken
            }
            ClientSize = target;
            if (locking)
            {
                _windowSizeLocked = true;
                // StartPosition=CenterScreen only ever centers the form once, at whatever size
                // it had the moment it was first shown - the initial bootstrap-guess size from
                // Load, not this real, final measurement. Without re-centering here, the window
                // just grows/shrinks from its existing top-left corner and drifts off-center.
                CenterOnScreen();
            }
        }

        if (IsHandleCreated && InvokeRequired) BeginInvoke(Apply);
        else Apply();
    }

    private void CenterOnScreen()
    {
        var area = Screen.FromControl(this).WorkingArea;
        Location = new Point(
            area.Left + Math.Max(0, (area.Width - Width) / 2),
            area.Top + Math.Max(0, (area.Height - Height) / 2));
    }

    private TabPage BuildDevicesTab()
    {
        var page = new TabPage("Devices");
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 4, ColumnCount = 1 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 280));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // This is a read-only report for the end user - Start Scan/Connect/auto-connect are
        // real actions with side effects (BLE radio activity, changing which device the app
        // drives), not something a report should let anyone trigger. Scanning/connecting
        // already happens automatically in the background regardless of these buttons.
        var toolbar = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Top };
        _scanButton.Click += (_, _) => ToggleScan();
        _connectButton.Click += async (_, _) => await ConnectToSelectedDeviceAsync();
        _scanButton.Visible = false;
        _connectButton.Visible = false;
        toolbar.Controls.Add(_scanButton);
        toolbar.Controls.Add(_connectButton);
        toolbar.Controls.Add(_connectionStatusLabel);

        var filterRow = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Top };
        // The free-text filter box was another editable control with no report value (and
        // MatchesFilter's text-search half just never matches anything with it gone/empty) -
        // the "likely devices only" checkbox alone already does the useful filtering.
        _likelyOnlyCheck.CheckedChanged += (_, _) => RerenderDeviceList();
        _autoConnectCheck.Visible = false;
        filterRow.Controls.Add(_likelyOnlyCheck);
        filterRow.Controls.Add(_autoConnectCheck);

        var guardianPanel = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
        guardianPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        guardianPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        guardianPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        guardianPanel.Controls.Add(new Label
        {
            AutoSize = true,
            Text = "Detected Guardian device(s) - correlated across all of a purifier's simultaneous BLE " +
                   "identities (connectable GATT + pairing/presence beacons). Connect here, not from the raw list below.",
        }, 0, 0);
        _guardianDeviceList.Columns.Add("JM1 ID", 120);
        _guardianDeviceList.Columns.Add("Type", 180);
        _guardianDeviceList.Columns.Add("Status", 220);
        _guardianDeviceList.Columns.Add("Best RSSI", 70);
        _guardianDeviceList.Columns.Add("Last seen", 90);
        _guardianDeviceList.SelectedIndexChanged += (_, _) => _connectGuardianButton.Enabled =
            _guardianDeviceList.SelectedItems.Count > 0 && _guardianDeviceList.SelectedItems[0].Tag is ulong;
        _guardianDeviceList.Resize += (_, _) =>
        {
            // Resize fires during initial TableLayoutPanel layout too, before the native handle
            // exists yet (BeginInvoke requires one) - nothing to size at that point anyway.
            if (_guardianDeviceList.IsHandleCreated) BeginInvoke(() => AutoSizeColumnsToContent(_guardianDeviceList));
        };
        guardianPanel.Controls.Add(_guardianDeviceList, 0, 1);
        _connectGuardianButton.Click += async (_, _) => await ConnectToSelectedGuardianDeviceAsync();
        _connectGuardianButton.Visible = false;
        guardianPanel.Controls.Add(_connectGuardianButton, 0, 2);

        _deviceList.View = View.Details;
        _deviceList.FullRowSelect = true;
        _deviceList.Columns.Add("Name", 140);
        _deviceList.Columns.Add("Address", 140);
        _deviceList.Columns.Add("RSSI", 50);
        _deviceList.Columns.Add("Connectable", 80);
        _deviceList.Columns.Add("Type", 220);
        _deviceList.Columns.Add("Advertised UUIDs", 240);
        _deviceList.Columns.Add("Beacon/Mfg Data", 280);
        _deviceList.SelectedIndexChanged += (_, _) => _connectButton.Enabled = _deviceList.SelectedItems.Count > 0;
        _deviceList.Resize += (_, _) =>
        {
            if (_deviceList.IsHandleCreated) BeginInvoke(() => AutoSizeColumnsToContent(_deviceList));
        };

        layout.Controls.Add(toolbar, 0, 0);
        layout.Controls.Add(filterRow, 0, 1);
        layout.Controls.Add(guardianPanel, 0, 2);
        layout.Controls.Add(_deviceList, 0, 3);
        page.Controls.Add(layout);
        return page;
    }

    /// <summary>Widens (never shrinks) every column so its full header text AND its widest
    /// current row value are both fully visible, no truncation either way. Call after any
    /// change to a ListView's rows (headers alone are measured once; row text changes every
    /// update, so this has to re-run then, not just at build time when the lists are empty).
    /// </summary>
    /// <summary>Grows every column to fit its content (never shrinks below that), then - if the
    /// report window is wider than the columns actually need - distributes the leftover width
    /// proportionally so the columns fill the window instead of leaving it mostly blank with
    /// individual columns still too narrow for their own text (previously required the user to
    /// manually drag each column wider by hand). Re-run this on the ListView's own Resize event
    /// too, not just on data updates, so widening the report window re-stretches them.</summary>
    /// <summary>Confirmed via crash.log: reading Items/Columns synchronously from a ListView's
    /// own Resize handler can NRE deep inside the native ListView wrapper when Resize fires
    /// mid-WmWindowPosChanged during a handle recreate (e.g. ReportHostForm reparenting this
    /// control into its own window tears down and rebuilds the native handle). Callers driven
    /// by Resize must defer via BeginInvoke so this runs after that native message finishes, not
    /// synchronously inside it - see the two ListView.Resize subscriptions below. The try/catch
    /// is a second layer: this is a cosmetic sizing helper, and no cosmetic helper should be
    /// able to take down the whole app.</summary>
    internal static void AutoSizeColumnsToContent(ListView lv)
    {
        if (!lv.IsHandleCreated || lv.Columns.Count == 0) return;
        try
        {
            using var g = lv.CreateGraphics();
            var needed = new int[lv.Columns.Count];
            foreach (ColumnHeader col in lv.Columns)
            {
                var w = TextRenderer.MeasureText(g, col.Text, lv.Font).Width + 28; // sort-glyph/margin
                foreach (ListViewItem item in lv.Items)
                {
                    if (col.Index >= item.SubItems.Count) continue;
                    var itemW = TextRenderer.MeasureText(g, item.SubItems[col.Index].Text, lv.Font).Width + 16;
                    if (itemW > w) w = itemW;
                }
                needed[col.Index] = w;
            }

            var totalNeeded = needed.Sum();
            var available = lv.ClientSize.Width - SystemInformation.VerticalScrollBarWidth;
            var extra = available - totalNeeded;
            for (var i = 0; i < lv.Columns.Count; i++)
            {
                var share = extra > 0 && totalNeeded > 0 ? extra * needed[i] / totalNeeded : 0;
                lv.Columns[i].Width = needed[i] + share;
            }
        }
        catch (Exception)
        {
            // Best-effort cosmetic sizing - a transient native-control state (e.g. mid handle
            // recreate) should never crash the app over column widths.
        }
    }

    private TabPage BuildDiagnosticsTab()
    {
        var page = new TabPage("Diagnostics");
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical, SplitterDistance = 320 };

        _gattTree.AfterSelect += (_, _) => OnGattTreeSelectionChanged();
        split.Panel1.Controls.Add(_gattTree);

        var rightLayout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
        rightLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rightLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rightLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // Read-only report: every action here (subscribe/read/write raw BLE, pin a
        // characteristic, force a service refresh) is a real, potentially state-changing
        // operation, not something a report should let the end user trigger. The tree and log
        // below still populate live from the app's own normal, automatic operation.
        var toolbar = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Top, Visible = false };
        _subscribeButton.Click += async (_, _) => await SubscribeSelectedAsync();
        _readButton.Click += async (_, _) => await ReadSelectedAsync();
        _writeButton.Click += async (_, _) => await WriteSelectedAsync();
        toolbar.Controls.Add(_subscribeButton);
        toolbar.Controls.Add(_readButton);
        toolbar.Controls.Add(_writeHexBox);
        toolbar.Controls.Add(_writeButton);
        var refreshButton = new Button { Text = "Refresh services", AutoSize = true };
        refreshButton.Click += async (_, _) => { if (_activeSession is { } s) await s.RefreshServicesAsync(); };
        toolbar.Controls.Add(refreshButton);
        _pinPairingCharButton.Click += (_, _) => PinCharacteristic(isPairing: true);
        _pinDataCharButton.Click += (_, _) => PinCharacteristic(isPairing: false);
        toolbar.Controls.Add(_pinPairingCharButton);
        toolbar.Controls.Add(_pinDataCharButton);

        rightLayout.Controls.Add(toolbar, 0, 0);
        rightLayout.Controls.Add(_pinnedCharsLabel, 0, 1);
        rightLayout.Controls.Add(_log, 0, 2);
        split.Panel2.Controls.Add(rightLayout);

        page.Controls.Add(split);
        return page;
    }

    private TabPage BuildStatusTab()
    {
        var page = new TabPage("Status (raw)");
        var note = new Label
        {
            Dock = DockStyle.Top,
            Height = 40,
            Text = "Raw text dump of the last DEVICE_STATUS frame. Prefer the Dashboard tab for the phone-style view. " +
                   "Populates automatically whenever a valid status frame is decoded (notify or Get Status).",
        };

        // Visually set the live data apart from the description above it - monospace (it's a
        // raw field dump, same treatment as the Diagnostics log) in a bordered card, so it
        // reads unambiguously as "the data" rather than more instructional text.
        _statusSummary.AutoSize = false;
        _statusSummary.Dock = DockStyle.Fill;
        _statusSummary.Font = new Font(FontFamily.GenericMonospace, 9.5f);
        _statusSummary.ForeColor = Color.FromArgb(0, 90, 40);
        _statusSummary.BackColor = Color.FromArgb(240, 246, 241);
        _statusSummary.Padding = new Padding(10);
        var dataCard = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(1),
            BackColor = Color.FromArgb(190, 205, 190),
        };
        dataCard.Controls.Add(_statusSummary);

        page.Controls.Add(dataCard);
        page.Controls.Add(note);
        return page;
    }

    /// <summary>
    /// Pins the currently tree-selected characteristic as either the pairing (key-exchange)
    /// or data/command target. Kept separate because testing showed a characteristic that
    /// accepted the pairing key write rejected Get Status/Set Speed outright with ATT "Write
    /// Not Permitted" - real evidence these are two different characteristics on this device,
    /// not one shared one.
    /// </summary>
    private void PinCharacteristic(bool isPairing)
    {
        var info = SelectedCharacteristic;
        if (info is null || _activeSession is null) return;
        if (isPairing) _activeSession.SetPairingCharacteristicUuid(info.Uuid);
        else _activeSession.SetDataCharacteristicUuid(info.Uuid);
        AppendLog($"Pinned {(isPairing ? "PAIRING" : "DATA/COMMAND")} characteristic: {info.Uuid}");
        UpdateControlButtonsEnabled();
    }

    /// <summary>Refreshes state driven by the active session/tree selection: the Dashboard's
    /// power/UV/timer/speed controls-enabled flag, and the Diagnostics pin buttons/label.</summary>
    private void UpdateControlButtonsEnabled()
    {
        var session = _activeSession;
        var canSend = session?.PrimingSucceeded == true && session?.DataCharacteristic?.CanWrite == true && session?.LocalKey is not null;
        _dashboard.SetControlsEnabled(canSend);
        _pinPairingCharButton.Enabled = SelectedCharacteristic?.CanWrite == true;
        _pinDataCharButton.Enabled = SelectedCharacteristic?.CanWrite == true;
        _pinnedCharsLabel.Text = $"Pairing char: {(session?.PairingCharacteristic?.Uuid.ToString() ?? "(none)")}   " +
                                  $"Data char: {(session?.DataCharacteristic?.Uuid.ToString() ?? "(none)")}";
    }

    private void ToggleScan()
    {
        if (_scanButton.Text == "Start Scan")
        {
            StartScanning();
        }
        else
        {
            _scanner.Stop();
            _scanButton.Text = "Start Scan";
        }
    }

    private void StartScanning()
    {
        _devicesByAddress.Clear();
        _devicesInPairingMode.Clear();
        _guardianDevices.Clear();
        _guardianDeviceList.Items.Clear();
        _deviceList.Items.Clear();
        _dashboard.SetDevices([], _activeSession?.Jm1Id);
        _scanner.Start();
        _scanButton.Text = "Stop Scan";
    }

    private void OnDeviceUpdated(DiscoveredDevice device)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => OnDeviceUpdated(device));
            return;
        }

        var isNew = !_devicesByAddress.ContainsKey(device.Address);
        _devicesByAddress[device.Address] = device;
        if (isNew)
        {
            AppendLog($"Found device: {device.Name ?? "(unnamed)"}  {device.AddressString}  RSSI={device.Rssi}  " +
                      $"Connectable={device.EverConnectable}  Types=[{string.Join(",", device.AdvertisementTypesSeen)}]  " +
                      $"UUIDs=[{string.Join(", ", device.ServiceUuids)}]");

            var jm1Ids = device.ServiceUuids.Where(IsLikelyJm1ServiceUuid).Select(TryExtractJm1UniqueId).Where(id => id is not null).ToList();
            if (jm1Ids.Count > 0)
            {
                AppendLog($"  -> advertises JM1 service UUID(s) decoding to device ID(s): {string.Join(", ", jm1Ids)}. " +
                          "Recoverable from the advertisement alone - no cloud lookup needed to identify this as a Guardian device.");
            }
        }

        // Edge-triggered: log only on the transition into/out of pairing mode, not on every
        // advertisement, since a device already in pairing mode re-fires this handler
        // constantly while the watcher is running.
        var nowPairing = IsInPairingMode(device);
        var wasPairing = _devicesInPairingMode.Contains(device.Address);
        if (nowPairing && !wasPairing)
        {
            _devicesInPairingMode.Add(device.Address);
            AppendLog($"*** PAIRING MODE: {device.Name ?? "(unnamed)"} {device.AddressString} is advertising the Link-button " +
                      "pairing beacon (guardian.js's GUARDIAN_I_UUID/BWG_I_UUID). This address itself is NOT connectable - it's a " +
                      "separate broadcast-only identity from the same physical unit. Check the \"Detected Guardian device(s)\" " +
                      "panel above the raw list for a correlated, connectable entry.");
        }
        else if (!nowPairing && wasPairing)
        {
            _devicesInPairingMode.Remove(device.Address);
            AppendLog($"Pairing mode ended for {device.Name ?? "(unnamed)"} {device.AddressString} (Link button released or timed out).");
        }

        UpdateCorrelatedGuardianDevices(device);

        var existing = _deviceList.Items.Cast<ListViewItem>().FirstOrDefault(i => (ulong)i.Tag! == device.Address);
        var uuids = string.Join(", ", device.ServiceUuids);
        var beaconInfo = BeaconInfoText(device);
        if (!MatchesFilter(device))
        {
            if (existing is not null)
            {
                _deviceList.Items.Remove(existing);
            }
            return;
        }

        if (existing is null)
        {
            var item = new ListViewItem(device.Name ?? "(unnamed)") { Tag = device.Address };
            item.SubItems.Add(device.AddressString);
            item.SubItems.Add(device.Rssi.ToString());
            item.SubItems.Add(device.EverConnectable ? "Yes" : "no");
            item.SubItems.Add(ClassifyDeviceType(device));
            item.SubItems.Add(uuids);
            item.SubItems.Add(beaconInfo);
            _deviceList.Items.Add(item);
            ApplyPairingHighlight(item, device);
        }
        else
        {
            existing.SubItems[0].Text = device.Name ?? "(unnamed)";
            existing.SubItems[2].Text = device.Rssi.ToString();
            existing.SubItems[3].Text = device.EverConnectable ? "Yes" : "no";
            existing.SubItems[4].Text = ClassifyDeviceType(device);
            existing.SubItems[5].Text = uuids;
            existing.SubItems[6].Text = beaconInfo;
            ApplyPairingHighlight(existing, device);
        }
        // Only worth the measuring work while the Devices report is actually open and on
        // screen - this runs on every single BLE advertisement, many times a second.
        if (_deviceList.IsHandleCreated) AutoSizeColumnsToContent(_deviceList);
    }

    /// <summary>
    /// Marks a device row as currently in Link-button pairing mode (see <see cref="IsInPairingMode"/>).
    /// Deliberately NOT green - green in this app means "connectable now" (see the Detected
    /// Guardian device panel), and a pairing-beacon row is never itself connectable. Using the
    /// same color for both was the exact bug that made connecting confusing.
    /// </summary>
    private static void ApplyPairingHighlight(ListViewItem item, DiscoveredDevice device)
    {
        var inPairingMode = IsInPairingMode(device);
        item.SubItems[0].Text = (inPairingMode ? "\U0001F517 " : "") + (device.Name ?? "(unnamed)");
        item.BackColor = inPairingMode ? Color.LightYellow : SystemColors.Window;
    }

    private static string BeaconInfoText(DiscoveredDevice device) =>
        device.BeaconUuids.Count > 0
            ? "iBeacon UUID: " + string.Join(", ", device.BeaconUuids)
            : string.Join(" | ", device.ManufacturerDataHex);

    private void OnScanError(string message)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => OnScanError(message));
            return;
        }
        AppendLog($"SCAN ERROR: {message}");
        _scanButton.Text = "Start Scan";
    }

    /// <summary>
    /// Ported from guardian.js's private <c>uniqueIdFromUuid()</c> (repo/js/guardian.js):
    /// the JM1 unique ID (matches the cloud API's "jm1UniqueId"/"jm1UniqId" fields) is not a
    /// separate lookup - it's embedded directly in the device's advertised GATT service
    /// UUID, split across the low byte of the 3rd hyphen-group and the first 3 bytes of the
    /// 5th group. This means a device's identity is recoverable from a passive BLE scan
    /// alone, no cloud call needed. Verified against the one real example available: service
    /// UUID 00000000-24F6-4000-A000-045E4ECD2577, captured in a real
    /// `guardian.hubea.com`/air/devices/list` response documented in
    /// bassrock/homebridge-germguardian's README, decodes via this pattern to jm1UniqueId
    /// 00045E4E - exactly the id field of that same captured response.
    /// </summary>
    private static readonly Regex Jm1UuidIdPattern = new(
        @"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{2}([0-9a-f]{2})-[0-9a-f]{4}-([0-9a-f]{6})[0-9a-f]{6}$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static string? TryExtractJm1UniqueId(Guid uuid)
    {
        var m = Jm1UuidIdPattern.Match(uuid.ToString());
        return m.Success ? (m.Groups[1].Value + m.Groups[2].Value).ToUpperInvariant() : null;
    }

    /// <summary>
    /// Matches the fixed "template" bytes of the one confirmed real Guardian JM1 service
    /// UUID (00000000-24F6-4000-A000-045E4ECD2577): the 2nd/4th hyphen-groups and the high
    /// byte of the 3rd group don't participate in the embedded unique ID (see
    /// <see cref="TryExtractJm1UniqueId"/>), so they're assumed constant across units of
    /// this product line - based on a single sample, so treat as a strong hint, not proof.
    /// A device matching this is near-certainly the right physical purifier; which
    /// characteristic underneath its service is the data channel is still unknown (see
    /// Testing plan in README).
    /// </summary>
    private static bool IsLikelyJm1ServiceUuid(Guid uuid)
    {
        var s = uuid.ToString();
        return s.Length == 36 &&
               s.AsSpan(9, 4).Equals("24f6", StringComparison.OrdinalIgnoreCase) &&
               s.AsSpan(14, 2).Equals("40", StringComparison.OrdinalIgnoreCase) &&
               s.AsSpan(19, 4).Equals("a000", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// iBeacon proximity UUIDs from guardian.js's <c>findRegisterableDevices()</c>
    /// (GUARDIAN_I_UUID / BWG_I_UUID). Per that function's comment, the JM1 module only
    /// advertises this "Product Beacon" while it's in a registerable state - i.e. while its
    /// physical "Link" button is being held down. Seeing one of these means a device is
    /// actively announcing "pair with me right now," the same signal the phone app's
    /// "hold Link, open app" pairing flow relies on to find the right device with no
    /// device-list guessing.
    /// </summary>
    private static readonly Guid PairingBeaconUuidPurifier = Guid.Parse("e7a5423f-3be6-1801-a753-001c4ddf8534");
    private static readonly Guid PairingBeaconUuidBwGateway = Guid.Parse("6d50f4f3-3be6-1801-8332-001c4d5900e3");

    /// <summary>
    /// Guesses at each characteristic's role by what strings sit immediately next to its UUID
    /// constant in the vendor's compiled binary (Payload/oem4guardiantech.app/oem4guardiantech,
    /// extracted via `rabin2 -zz`). Compiled string literals appear in source order, so a UUID
    /// sitting right next to e.g. "generateLocalKey"/"decryptLocalKey" is very likely used by
    /// that same method. This is inference from adjacency, not a disassembled xref - a hint to
    /// prioritize testing, not a confirmed mapping. Notably, 00000010/00000011 (which testing
    /// had been targeting for pairing) sit next to ChunkSeqNo/DataBlockReceiver strings - a
    /// generic Zeemote SDK chunked-receive channel, nothing to do with Guardian pairing at all.
    /// </summary>
    private static string? KnownCharacteristicHint(Guid uuid)
    {
        var s = uuid.ToString();
        return s switch
        {
            "0000f011-24f6-4000-a000-000000000000" or "0000f012-24f6-4000-a000-000000000000" =>
                "near \"localKey\"/\"generateLocalKey\"/\"decryptLocalKey\" in the binary - try this for PAIRING",
            "0000f009-24f6-4000-a000-000000000000" =>
                "near \"getPairingRequest\" in the binary - possible pairing trigger",
            "00000012-24f6-4000-a000-000000000000" or "00000013-24f6-4000-a000-000000000000" =>
                "near \"ZEDataBlockSenderImpl\"/\"DataBlockSender\" in the binary - possible DATA/command send channel",
            "00000010-24f6-4000-a000-000000000000" or "00000011-24f6-4000-a000-000000000000" =>
                "near \"DataBlockReceiver\"/\"ChunkSeqNo\" in the binary - generic receive channel, NOT confirmed pairing (previously guessed, likely wrong)",
            _ => null,
        };
    }

    private static bool IsInPairingMode(DiscoveredDevice device) =>
        device.BeaconUuids.Contains(PairingBeaconUuidPurifier) || device.BeaconUuids.Contains(PairingBeaconUuidBwGateway);

    /// <summary>Human-readable answer to "what kind of BLE identity is this row" - a single
    /// physical purifier advertises several simultaneous, independent identities at once (see
    /// README.md "Two physical JM1 devices may be nearby" / "Pairing-mode beacon detection"), so
    /// the raw scan list can show what looks like several devices for one real unit. This is
    /// what actually distinguishes the connectable one from the beacon-only one that always
    /// fails to connect.</summary>
    private static string ClassifyDeviceType(DiscoveredDevice device)
    {
        if (IsInPairingMode(device))
            return "Pairing beacon (Link held) - not connectable";
        if (device.EverConnectable && device.ServiceUuids.Any(IsLikelyJm1ServiceUuid))
            return "Connectable (Guardian GATT)";
        if (device.EverConnectable)
            return "Connectable (other BLE)";
        return "Beacon-only (not connectable)";
    }

    /// <summary>
    /// Ported from guardian.js's findRegisterableDevices()'s beaconFilter:
    /// <c>('0000000' + (beacon.major &lt;&lt; 16 | beacon.minor).toString(16).toUpperCase()).slice(-8)</c>.
    /// Only meaningful for the two known pairing beacon UUIDs - for any other beacon this is
    /// just an arbitrary major/minor with no known ID meaning.
    /// </summary>
    private static string? TryGetJm1IdFromBeacon((Guid ProximityUuid, ushort Major, ushort Minor) beacon)
    {
        if (beacon.ProximityUuid != PairingBeaconUuidPurifier && beacon.ProximityUuid != PairingBeaconUuidBwGateway)
        {
            return null;
        }
        return (((uint)beacon.Major << 16) | beacon.Minor).ToString("X8");
    }

    /// <summary>
    /// Correlates every BLE address/identity seen so far into one row per physical purifier,
    /// keyed by JM1 unique ID - mirroring what the phone app's native SDK does internally via
    /// getNearbyJm1s(), which is why the phone app never makes you pick from a raw scan list.
    /// A device can contribute an ID via its connectable service UUID
    /// (<see cref="TryExtractJm1UniqueId"/>) and/or a pairing beacon's major/minor
    /// (<see cref="TryGetJm1IdFromBeacon"/>); both decode to the same ID for the same unit.
    /// </summary>
    private void UpdateCorrelatedGuardianDevices(DiscoveredDevice device)
    {
        var ids = new HashSet<string>();
        // Which IDs (if any) were just seen advertising the BwGateway-specific pairing beacon,
        // as opposed to the Purifier one or a plain connectable service UUID (which can't tell
        // the two apart at all - see IsLikelyJm1ServiceUuid's doc comment).
        var gatewayIds = new HashSet<string>();
        // IDs just seen advertising the PURIFIER-specific beacon - i.e. Link is being held
        // right now for this exact unit. Drives the "Pair a new device" safety gate.
        var purifierBeaconIds = new HashSet<string>();
        // The advertised service UUID that decoded each ID - the reliable, scan-time source
        // for masterUUID (see CorrelatedGuardianDevice.AdvertisedServiceUuid).
        var advertisedServiceUuidById = new Dictionary<string, Guid>();
        foreach (var uuid in device.ServiceUuids)
        {
            if (IsLikelyJm1ServiceUuid(uuid) && TryExtractJm1UniqueId(uuid) is { } serviceId)
            {
                ids.Add(serviceId);
                advertisedServiceUuidById[serviceId] = uuid;
            }
        }
        foreach (var beacon in device.Beacons)
        {
            if (TryGetJm1IdFromBeacon(beacon) is { } beaconId)
            {
                ids.Add(beaconId);
                if (beacon.ProximityUuid == PairingBeaconUuidBwGateway)
                {
                    gatewayIds.Add(beaconId);
                }
                else if (beacon.ProximityUuid == PairingBeaconUuidPurifier)
                {
                    purifierBeaconIds.Add(beaconId);
                }
            }
        }
        if (ids.Count == 0) return;

        var isConnectableJm1 = device.EverConnectable && device.ServiceUuids.Any(IsLikelyJm1ServiceUuid);
        var isPairingBeacon = IsInPairingMode(device);
        var anyNewDevice = false;

        foreach (var id in ids)
        {
            if (!_guardianDevices.TryGetValue(id, out var g))
            {
                g = new CorrelatedGuardianDevice { Jm1Id = id };
                _guardianDevices[id] = g;
                anyNewDevice = true;
            }
            var wasConnectable = g.ConnectableAddress is not null;
            g.LastSeen = DateTimeOffset.Now;
            if (device.Rssi > g.BestRssi) g.BestRssi = device.Rssi;
            if (isConnectableJm1) g.ConnectableAddress = device.Address;
            if (advertisedServiceUuidById.TryGetValue(id, out var advertisedUuid)) g.AdvertisedServiceUuid = advertisedUuid;
            if (isPairingBeacon) g.PairingBeaconSeen = true;
            if (purifierBeaconIds.Contains(id)) g.LastPurifierBeaconSeenUtc = DateTimeOffset.UtcNow;
            if (gatewayIds.Contains(id) && !g.IsConfirmedGateway)
            {
                g.IsConfirmedGateway = true;
                AppendLog($"  -> JM1 ID {id} confirmed as BwGateway (pairing beacon UUID match, not the Purifier) - " +
                          "excluded from the device picker and auto-connect.");
                RefreshDeviceDropdown(); // in case it was already listed before this beacon confirmed it
            }

            if (!wasConnectable && g.ConnectableAddress is not null &&
                _autoConnectCheck.Checked && !_autoConnectInProgress && !_keyBleProbeInProgress &&
                !(_activeSession?.IsConnected ?? false) &&
                !_exhaustedJm1Ids.Contains(g.Jm1Id) && !g.IsConfirmedGateway &&
                IsSelectableGuardianDevice(g))
            {
                _autoConnectInProgress = true;
                AppendLog($"Auto-connecting to Guardian device {g.Jm1Id} (like the phone app: found -> stop scan -> connect)...");
                _scanner.Stop();
                _scanButton.Text = "Start Scan";
                _ = AutoConnectAsync(g.Jm1Id);
            }
        }

        RerenderGuardianDeviceList();
        if (anyNewDevice) RefreshDeviceDropdown();
    }

    /// <summary>
    /// Startup auto-connect. Prefers the last-active device (if it's known and currently
    /// connectable) over "whichever was found first", then hands off to
    /// <see cref="SwitchActiveDeviceAsync"/>. Kept deliberately simple — no retry/wait loop
    /// beyond what today's discovery-driven auto-connect already does.
    /// </summary>
    private async Task AutoConnectAsync(string foundJm1Id)
    {
        try
        {
            var targetId = foundJm1Id;
            var lastId = _deviceNameStore.LastActiveJm1Id;
            if (!string.IsNullOrEmpty(lastId) && lastId != foundJm1Id &&
                _guardianDevices.TryGetValue(lastId, out var lastDev) && lastDev.ConnectableAddress is not null &&
                (GuardianDeviceSession.IsKnownDevice(lastId) || _deviceNameStore.GetLocalKey(lastId) is not null))
            {
                AppendLog($"Auto-connect: preferring last-active device {lastId} over first-found {foundJm1Id}.");
                targetId = lastId;
            }
            await SwitchActiveDeviceAsync(targetId);
        }
        finally
        {
            _autoConnectInProgress = false;
        }
    }

    /// <summary>
    /// Updates rows in place rather than clearing/rebuilding the list - this runs on every
    /// single BLE advertisement (many times a second), and clearing the ListView that often
    /// silently dropped the user's selection (and therefore disabled the Connect button)
    /// almost as soon as they clicked a row.
    /// </summary>
    private void RerenderGuardianDeviceList()
    {
        foreach (var g in _guardianDevices.Values)
        {
            var existing = _guardianDeviceList.Items.Cast<ListViewItem>().FirstOrDefault(i => i.Text == g.Jm1Id);

            // Same filter as the Dashboard's own device dropdown (IsSelectableGuardianDevice) -
            // without this, the BwGateway companion chip a purifier advertises alongside itself
            // (see README.md "Two physical JM1 devices may be nearby") shows up here as if it
            // were a second real, usable unit, which is exactly what confused testing earlier.
            if (!IsSelectableGuardianDevice(g))
            {
                if (existing is not null) _guardianDeviceList.Items.Remove(existing);
                continue;
            }

            var status = g.ConnectableAddress is { } addr
                ? $"✅ READY - connectable at {(_devicesByAddress.TryGetValue(addr, out var d) ? d.AddressString : addr.ToString("X12"))}"
                : g.PairingBeaconSeen
                    ? "Pairing beacon seen, not connectable yet - keep scanning"
                    : "Seen, not connectable";
            const string type = "Purifier (has a known key)";

            if (existing is null)
            {
                var item = new ListViewItem(g.Jm1Id) { Tag = g.ConnectableAddress };
                item.SubItems.Add(type);
                item.SubItems.Add(status);
                item.SubItems.Add(g.BestRssi.ToString());
                item.SubItems.Add(g.LastSeen.ToString("HH:mm:ss"));
                if (g.ConnectableAddress is not null) item.BackColor = Color.PaleGreen;
                _guardianDeviceList.Items.Add(item);
            }
            else
            {
                existing.Tag = g.ConnectableAddress;
                existing.SubItems[1].Text = type;
                existing.SubItems[2].Text = status;
                existing.SubItems[3].Text = g.BestRssi.ToString();
                existing.SubItems[4].Text = g.LastSeen.ToString("HH:mm:ss");
                existing.BackColor = g.ConnectableAddress is not null ? Color.PaleGreen : SystemColors.Window;
            }
        }
        if (_guardianDeviceList.IsHandleCreated) AutoSizeColumnsToContent(_guardianDeviceList);
    }

    /// <summary>
    /// Matches either the iBeacon-style UUID pattern seen in the JS (3be6-1801), Aplix
    /// Corporation's own Bluetooth-SIG-registered 16-bit UUIDs (0xFEF8/0xFEF7), or the
    /// confirmed <see cref="IsLikelyJm1ServiceUuid"/> pattern.
    /// </summary>
    private static bool IsLikelyAplixUuid(Guid uuid)
    {
        var s = uuid.ToString();
        return s.Contains("3be6-1801", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("0000fef8", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("0000fef7", StringComparison.OrdinalIgnoreCase) ||
               IsLikelyJm1ServiceUuid(uuid);
    }

    private bool MatchesFilter(DiscoveredDevice device)
    {
        if (_likelyOnlyCheck.Checked &&
            !device.ServiceUuids.Any(IsLikelyAplixUuid) &&
            !device.BeaconUuids.Any(IsLikelyAplixUuid))
        {
            return false;
        }

        var filter = _deviceFilterBox.Text.Trim();
        if (filter.Length == 0) return true;

        return (device.Name?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false) ||
               device.AddressString.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               device.ServiceUuids.Any(u => u.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase)) ||
               device.BeaconUuids.Any(u => u.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase)) ||
               device.ManufacturerDataHex.Any(h => h.Contains(filter, StringComparison.OrdinalIgnoreCase));
    }

    private void RerenderDeviceList()
    {
        _deviceList.Items.Clear();
        foreach (var device in _devicesByAddress.Values.Where(MatchesFilter))
        {
            var item = new ListViewItem(device.Name ?? "(unnamed)") { Tag = device.Address };
            item.SubItems.Add(device.AddressString);
            item.SubItems.Add(device.Rssi.ToString());
            item.SubItems.Add(device.EverConnectable ? "Yes" : "no");
            item.SubItems.Add(ClassifyDeviceType(device));
            item.SubItems.Add(string.Join(", ", device.ServiceUuids));
            item.SubItems.Add(BeaconInfoText(device));
            _deviceList.Items.Add(item);
            ApplyPairingHighlight(item, device);
        }
        if (_deviceList.IsHandleCreated) AutoSizeColumnsToContent(_deviceList);
    }

    private Task ConnectToSelectedDeviceAsync()
    {
        if (_deviceList.SelectedItems.Count == 0) return Task.CompletedTask;
        var address = (ulong)_deviceList.SelectedItems[0].Tag!;
        // The session model is keyed by JM1 ID; resolve the raw address back to a correlated
        // Guardian device so we know which logical unit this is. A raw device with no JM1
        // correlation isn't something the session/auth layer can drive.
        var match = _guardianDevices.Values.FirstOrDefault(g => g.ConnectableAddress == address);
        if (match is null)
        {
            AppendLog("Connect: the selected raw device isn't a correlated Guardian device — " +
                      "use the \"Detected Guardian device(s)\" panel above instead.");
            return Task.CompletedTask;
        }
        return SwitchActiveDeviceAsync(match.Jm1Id);
    }

    private Task ConnectToSelectedGuardianDeviceAsync()
    {
        if (_guardianDeviceList.SelectedItems.Count == 0 || _guardianDeviceList.SelectedItems[0].Tag is not ulong)
        {
            return Task.CompletedTask;
        }
        return SwitchActiveDeviceAsync(_guardianDeviceList.SelectedItems[0].Text);
    }

    /// <summary>
    /// A live scan can see two JM1 devices at once (a Purifier and a BwGateway - see README),
    /// and auto-connect just grabs whichever becomes connectable first with no way to tell
    /// them apart before connecting. If every known candidate has been tried on the current
    /// device and none worked, that's itself evidence this might be the wrong physical unit -
    /// switch to a different already-detected connectable device instead of looping forever
    /// on a dead end.
    /// </summary>
    private readonly HashSet<string> _exhaustedJm1Ids = [];

    /// <summary>
    /// Legacy auto-trial escape hatch (only reachable from the dead candidate-probing
    /// scaffolding). Catalog-scoped: it exhausts the current device and switches to a
    /// different detected one, so it stays on MainForm and drives the switch through the
    /// public session API + <see cref="SwitchActiveDeviceAsync"/>.
    /// </summary>
    private async Task SwitchToUntriedDeviceOrGiveUpAsync()
    {
        if (_activeSession?.Jm1Id is { } currentId)
        {
            _exhaustedJm1Ids.Add(currentId);
        }

        var alternate = _guardianDevices.Values.FirstOrDefault(g =>
            g.ConnectableAddress is not null && !_exhaustedJm1Ids.Contains(g.Jm1Id) && !g.IsConfirmedGateway);

        if (alternate is null)
        {
            // Not necessarily "no alternate exists" - a fresh scan may not have rediscovered
            // one yet (auto-connect stops scanning the instant *any* device becomes
            // connectable, which kept re-grabbing the same now-excluded device before the
            // other one had a chance to show up). Resume scanning - the exhausted-ID check
            // above now stops auto-connect from re-grabbing this same device, so the next
            // connectable candidate found should be a genuinely different one.
            AppendLog("AUTO-TRIAL: no other detected Guardian device known yet - resuming scan to look for one " +
                      "(this device's JM1 ID is now excluded from auto-connect, so a rescan won't just re-grab it).");
            if (_activeSession is { } s) await s.TeardownAsync("exhausted candidates");
            _connectionStatusLabel.Text = "Disconnected (exhausted candidates) - rescanning for a different device...";
            StartScanning();
            return;
        }

        AppendLog($"AUTO-TRIAL: switching to a different detected device (JM1 ID {alternate.Jm1Id}) - this one may be the " +
                  "Gateway rather than the Purifier, or use a different characteristic layout entirely.");
        await SwitchActiveDeviceAsync(alternate.Jm1Id);
    }

    private GattCharacteristicInfo? SelectedCharacteristic =>
        _gattTree.SelectedNode?.Tag is Guid uuid && _activeSession is { } s && s.TryGetCharacteristic(uuid, out var info) ? info : null;

    /// <summary>
    /// Remembers the last manually-picked characteristic across reconnects. Reconnecting
    /// rebuilds the GATT tree from scratch, which used to silently drop the selection - the
    /// user had to re-click the right node by hand inside an ever-shrinking connected window
    /// every single reconnect cycle. RebuildGattTree re-selects this UUID automatically
    /// once it reappears in the rebuilt tree.
    /// </summary>
    private Guid? _pinnedCharacteristicUuid;

    /// <summary>
    /// Rebuilds the Diagnostics GATT tree from a session's freshly discovered services. The
    /// tree is a MainForm UI control; the session owns the authoritative characteristic dict.
    /// The winning-characteristic dedup here mirrors the session's own
    /// <see cref="GuardianDeviceSession.Jm1ServicePreference"/> so the same chars are shown.
    /// </summary>
    private void RebuildGattTree(List<GattServiceInfo> services)
    {
        _gattTree.Nodes.Clear();
        var shown = new Dictionary<Guid, Guid>(); // char UUID -> service UUID currently shown
        foreach (var service in services)
        {
            var isKnownService = IsLikelyJm1ServiceUuid(service.Uuid);
            var jm1Id = isKnownService ? TryExtractJm1UniqueId(service.Uuid) : null;
            var serviceNode = new TreeNode(isKnownService
                ? $"Service {service.Uuid} ★ LIKELY APLIX/HUBEA SERVICE (JM1 ID {jm1Id}) - check these characteristics first"
                : $"Service {service.Uuid}");
            if (isKnownService)
            {
                serviceNode.ForeColor = Color.Green;
            }
            foreach (var ch in service.Characteristics)
            {
                if (shown.TryGetValue(ch.Uuid, out var existingSvc))
                {
                    var keep = (_activeSession?.Jm1ServicePreference(existingSvc) ?? 0) >= (_activeSession?.Jm1ServicePreference(service.Uuid) ?? 0);
                    if (keep) continue;
                }
                shown[ch.Uuid] = service.Uuid;
                var props = new List<string>();
                if (ch.CanRead) props.Add("Read");
                if (ch.CanWrite) props.Add("Write");
                if (ch.CanNotify) props.Add("Notify");
                var hint = KnownCharacteristicHint(ch.Uuid);
                var label = hint is null
                    ? $"Char {ch.Uuid} [{string.Join(",", props)}]"
                    : $"Char {ch.Uuid} [{string.Join(",", props)}] <<< {hint}";
                var charNode = new TreeNode(label) { Tag = ch.Uuid };
                if (isKnownService) charNode.ForeColor = Color.Green;
                if (hint is not null) charNode.BackColor = Color.Yellow;
                serviceNode.Nodes.Add(charNode);
                if (ch.Uuid == _pinnedCharacteristicUuid)
                {
                    _gattTree.SelectedNode = charNode;
                }
            }
            _gattTree.Nodes.Add(serviceNode);
        }
        _gattTree.ExpandAll();
    }

    private void OnGattTreeSelectionChanged()
    {
        var info = SelectedCharacteristic;
        _subscribeButton.Enabled = info?.CanNotify == true;
        _readButton.Enabled = info?.CanRead == true;
        _writeButton.Enabled = info?.CanWrite == true;
        if (info is not null) _pinnedCharacteristicUuid = info.Uuid;
        UpdateControlButtonsEnabled();
    }

    private async Task SubscribeSelectedAsync()
    {
        var info = SelectedCharacteristic;
        if (info is null || _activeSession is not { } session) return;
        try
        {
            await session.SubscribeAsync(info);
            AppendLog($"Subscribed to {info.Uuid}.");
        }
        catch (Exception ex)
        {
            AppendLog($"Subscribe failed: {FormatException(ex)}");
        }
    }

    private async Task ReadSelectedAsync()
    {
        var info = SelectedCharacteristic;
        if (info is null || _activeSession is not { } session) return;
        try
        {
            var data = await session.ReadAsync(info);
            session.LogIncoming(info.Uuid, data, "READ");
        }
        catch (Exception ex)
        {
            AppendLog($"Read failed: {FormatException(ex)}");
        }
    }

    private async Task WriteSelectedAsync()
    {
        var info = SelectedCharacteristic;
        if (info is null || _activeSession is not { } session) return;
        var bytes = ParseHex(_writeHexBox.Text);
        if (bytes is null)
        {
            AppendLog("Invalid hex input for write.");
            return;
        }
        try
        {
            await session.WriteAsync(info, bytes);
            AppendLog($"WROTE  {info.Uuid}  {ToHex(bytes)}");
        }
        catch (Exception ex)
        {
            AppendLog($"Write failed: {FormatException(ex)}");
        }
    }

    /// <summary>
    /// Updates the raw Status tab text and the phone-style Dashboard from a status the active
    /// session just decoded. This is the UI half of the old MainForm.UpdateStatus; the session
    /// keeps the _lastStatus/_lastOnSettings bookkeeping and raises StatusChanged.
    /// </summary>
    private void OnSessionStatusChanged(GuardianProtocol.Status status, string? sourceNote)
    {
        var filterPct = 100 - (status.FilterUsedTimeHours * 100 / GuardianProtocol.ReplacementTime.FilterHours);
        var bulbPct = 100 - (status.UvBulbUsedTimeHours * 100 / GuardianProtocol.ReplacementTime.BulbHours);
        _statusSummary.Text =
            $"Power: {status.Power}   Wind: {status.Wind}   Auto: {status.Auto}   Timer: {status.Timer}h   UV: {status.Uv}\n" +
            $"Air Quality: {status.AirQuality}\n" +
            $"Filter life: ~{Math.Max(filterPct, 0)}% ({status.FilterUsedTimeHours}h used)\n" +
            $"UV bulb life: ~{Math.Max(bulbPct, 0)}% ({status.UvBulbUsedTimeHours}h used)";
        var note = sourceNote ?? "Live from device";
        _dashboard.ApplyStatus(status, note);
    }

    /// <summary>
    /// Lives next to the exe so "Open session log" (which already used this same path) actually
    /// finds it - a prior hardcoded absolute dev-machine path here meant that feature could
    /// never find the log it was looking for, and wouldn't have worked at all on another
    /// machine. Holds only the current run - see <see cref="RotateSessionLogs"/> for prior runs.
    /// </summary>
    private static readonly string LogFilePath = Path.Combine(AppContext.BaseDirectory, "session.log");

    /// <summary>Max number of past-session log files kept alongside the current one
    /// (session.1.log .. session.{MaxRotatedSessionLogs}.log) - without a cap, a long-lived
    /// install would otherwise accumulate one of these forever, one per launch.</summary>
    private const int MaxRotatedSessionLogs = 4;

    /// <summary>Shifts session.log -> session.1.log -> session.2.log -> ... before a fresh
    /// session.log is created, so the last few runs stay available (useful when a bug only
    /// shows up after restarting) without growing without bound - oldest beyond
    /// <see cref="MaxRotatedSessionLogs"/> is dropped.</summary>
    private static void RotateSessionLogs()
    {
        var dir = Path.GetDirectoryName(LogFilePath)!;
        var oldest = Path.Combine(dir, $"session.{MaxRotatedSessionLogs}.log");
        if (File.Exists(oldest)) File.Delete(oldest);

        for (var i = MaxRotatedSessionLogs - 1; i >= 1; i--)
        {
            var from = Path.Combine(dir, $"session.{i}.log");
            var to = Path.Combine(dir, $"session.{i + 1}.log");
            if (File.Exists(from)) File.Move(from, to);
        }

        if (File.Exists(LogFilePath)) File.Move(LogFilePath, Path.Combine(dir, "session.1.log"));
    }

    private void AppendLog(string line)
    {
        var formatted = $"[{DateTime.Now:HH:mm:ss.fff}] {line}";
        _log.AppendText(formatted + Environment.NewLine);
        try
        {
            File.AppendAllText(LogFilePath, formatted + Environment.NewLine);
        }
        catch
        {
            // Best-effort - never let file logging break the app.
        }
    }

    /// <summary>
    /// Some WinRT-originated exceptions (esp. COMException from a BLE operation that
    /// timed out or got interrupted by a link drop) have an empty Message. Always include
    /// the type name and HRESULT so a failure is never logged as a blank string.
    /// </summary>
    private static string FormatException(Exception ex)
    {
        var msg = string.IsNullOrWhiteSpace(ex.Message) ? "(no message)" : ex.Message;
        var hresult = ex is System.Runtime.InteropServices.COMException or System.Runtime.InteropServices.ExternalException
            ? $" HRESULT=0x{ex.HResult:X8}"
            : "";
        return $"{ex.GetType().Name}: {msg}{hresult}";
    }

    private static string ToHex(byte[] data) => string.Join(" ", data.Select(b => b.ToString("X2")));

    private static byte[]? ParseHex(string text)
    {
        var tokens = text.Split([' ', ',', '-'], StringSplitOptions.RemoveEmptyEntries);
        try
        {
            return [.. tokens.Select(t => Convert.ToByte(t, 16))];
        }
        catch
        {
            return null;
        }
    }
}
