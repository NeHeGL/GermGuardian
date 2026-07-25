using System.Text.Json;
using GermGuardianTray.Protocol;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace GermGuardianTray.UI;

/// <summary>
/// Phone-app clone of the Guardian Technologies control screen (WebView2 + local HTML/CSS).
/// </summary>
public sealed class DashboardPanel : UserControl
{
    private readonly WebView2 _web = new() { Dock = DockStyle.Fill };
    private bool _ready;
    private GuardianProtocol.Status? _pendingStatus;
    private bool _pendingEmpty = true;
    private bool _controlsEnabled;

    public event Func<bool, Task>? PowerRequested;
    public event Func<bool, Task>? UvRequested;
    public event Func<int, Task>? TimerRequested;
    public event Func<bool, int?, Task>? SpeedRequested;
    /// <summary>
    /// Fired when the phone canvas reports its natural content size plus the CSS viewport size
    /// it was measured against (contentHeight, viewportWidth, viewportHeight) - all in WebView2's
    /// own CSS px, which does NOT map 1:1 to the WinForms control size that hosts it under
    /// non-100% display scaling. The host uses the viewport numbers to work out that ratio.
    /// </summary>
    public event Action<int, int, int>? ContentSizeReported;
    /// <summary>User picked a different unit from the top-bar device dropdown (JM1 ID payload).</summary>
    public event Func<string, Task>? DeviceSelected;
    /// <summary>User clicked the top-bar gear icon (opens the settings panel in the WebView).</summary>
    public event Func<Task>? GearMenuRequested;
    /// <summary>Settings panel opened — host should push current prefs via ApplySettings.</summary>
    public event Func<Task>? SettingsRequested;
    /// <summary>Settings panel closed (back/gear-toggle) — host should restore normal chrome
    /// (e.g. the window title).</summary>
    public event Func<Task>? SettingsClosed;
    public event Func<string, Task>? ThemeChanged;
    public event Func<int, Task>? PollingChanged;
    public event Func<Task>? ShowLocalKeyRequested;
    public event Func<string, Task>? OpenReportRequested;
    /// <summary>User edited the inline "Device Name" field in Settings and committed it
    /// (blur/Enter) - payload is the new trimmed, non-empty name.</summary>
    public event Func<string, Task>? DeviceNameChanged;
    /// <summary>User clicked the single "Add / recover device" action - was previously two
    /// separate buttons ("Pair a new device" / "Recover localKey"), merged since the vendor's
    /// own flow never distinguishes the two cases either.</summary>
    public event Func<Task>? AddOrRecoverDeviceRequested;

    public DashboardPanel()
    {
        Dock = DockStyle.Fill;
        BackColor = Color.Black;
        Controls.Add(_web);
        HandleCreated += async (_, _) => await InitWebAsync();
    }

    private async Task InitWebAsync()
    {
        try
        {
            await _web.EnsureCoreWebView2Async();
            _web.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
            _web.CoreWebView2.Settings.IsStatusBarEnabled = false;
            _web.CoreWebView2.Settings.AreDevToolsEnabled = false;
            _web.ZoomFactor = 1.0;
            _web.CoreWebView2.WebMessageReceived += OnWebMessage;

            var dir = Path.Combine(AppContext.BaseDirectory, "Assets", "dashboard");
            var index = Path.Combine(dir, "index.html");
            if (!File.Exists(index))
            {
                // Dev: running from repo without copy-to-output yet
                var alt = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Assets", "dashboard", "index.html"));
                if (File.Exists(alt))
                {
                    dir = Path.GetDirectoryName(alt)!;
                    index = alt;
                }
            }

            _web.CoreWebView2.SetVirtualHostNameToFolderMapping(
                "gg.dashboard", dir, CoreWebView2HostResourceAccessKind.Allow);
            _web.CoreWebView2.Navigate("https://gg.dashboard/index.html");
            _web.CoreWebView2.NavigationCompleted += async (_, e) =>
            {
                if (!e.IsSuccess) return;
                _ready = true;
                await ApplyControlsEnabledAsync(_controlsEnabled);
                if (_pendingStatus is { } s)
                    await PushStatusAsync(s, _pendingSourceNote);
                else if (_pendingEmpty)
                    await EvalAsync($"applyEmpty({(_pendingEmptyHasKnownDevices ? "true" : "false")})");
                if (_pendingDevices is { } pd)
                    await PushDevicesAsync(pd.Devices, pd.SelectedId);
                if (_pendingSettings is { } ps)
                    await PushSettingsAsync(ps.Theme, ps.Effective, ps.Polling, ps.HasKey, ps.Label);
            };
        }
        catch (Exception ex)
        {
            Controls.Clear();
            Controls.Add(new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleCenter,
                ForeColor = Color.White,
                BackColor = Color.Black,
                Text = "Dashboard WebView failed to start:\n" + ex.Message,
            });
        }
    }

    private void OnWebMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            // WebMessageAsJson for postMessage(object) is the object itself.
            var type = root.TryGetProperty("type", out var t) ? t.GetString() : null;
            switch (type)
            {
                case "power" when PowerRequested is not null:
                    // Do not await BLE here — that stalls the WebView message pump when the
                    // user spam-clicks and makes the whole dashboard feel frozen.
                    _ = PowerRequested(root.GetProperty("value").GetBoolean());
                    break;
                case "uv" when UvRequested is not null:
                    _ = UvRequested(root.GetProperty("value").GetBoolean());
                    break;
                case "timer" when TimerRequested is not null:
                    _ = TimerRequested(root.GetProperty("value").GetInt32());
                    break;
                case "speed" when SpeedRequested is not null:
                    var auto = root.GetProperty("auto").GetBoolean();
                    int? wind = root.TryGetProperty("wind", out var w) ? w.GetInt32() : null;
                    _ = SpeedRequested(auto, wind);
                    break;
                case "layout":
                    if (root.TryGetProperty("height", out var heightEl))
                    {
                        var h = heightEl.GetInt32();
                        var vh = root.TryGetProperty("viewportHeight", out var vhEl) ? vhEl.GetInt32() : 0;
                        var vw = root.TryGetProperty("viewportWidth", out var vwEl) ? vwEl.GetInt32() : 0;
                        if (h > 0)
                            ContentSizeReported?.Invoke(h, vw, vh);
                    }
                    break;
                case "deviceSelected" when DeviceSelected is not null:
                    _ = DeviceSelected(root.GetProperty("deviceId").GetString() ?? "");
                    break;
                case "openGearMenu" when GearMenuRequested is not null:
                    _ = GearMenuRequested();
                    break;
                case "requestSettings" when SettingsRequested is not null:
                    _ = SettingsRequested();
                    break;
                case "settingsClosed" when SettingsClosed is not null:
                    _ = SettingsClosed();
                    break;
                case "setTheme" when ThemeChanged is not null:
                    _ = ThemeChanged(root.GetProperty("value").GetString() ?? "system");
                    break;
                case "setPolling" when PollingChanged is not null:
                    _ = PollingChanged(root.GetProperty("seconds").GetInt32());
                    break;
                case "showLocalKey" when ShowLocalKeyRequested is not null:
                    _ = ShowLocalKeyRequested();
                    break;
                case "openReport" when OpenReportRequested is not null:
                    _ = OpenReportRequested(root.GetProperty("report").GetString() ?? "");
                    break;
                case "setDeviceName" when DeviceNameChanged is not null:
                    var newName = root.GetProperty("value").GetString();
                    if (!string.IsNullOrWhiteSpace(newName))
                        _ = DeviceNameChanged(newName);
                    break;
                case "addOrRecoverDevice" when AddOrRecoverDeviceRequested is not null:
                    _ = AddOrRecoverDeviceRequested();
                    break;
            }
        }
        catch
        {
            // Ignore malformed web messages.
        }
    }

    public void SetBusy(bool busy)
    {
        if (_ready)
            _ = SetBusyAsync(busy);
    }

    public Task SetBusyAsync(bool busy)
    {
        if (!_ready) return Task.CompletedTask;
        return EvalAsync($"setBusy({(busy ? "true" : "false")})");
    }

    public void SetNote(string text)
    {
        if (_ready)
            _ = EvalAsync($"setNote({System.Text.Json.JsonSerializer.Serialize(text)})");
    }

    public void SetBanner(string text, string cssClass = "off")
    {
        if (_ready)
        {
            var t = System.Text.Json.JsonSerializer.Serialize(text);
            var c = System.Text.Json.JsonSerializer.Serialize(cssClass);
            _ = EvalAsync($"setBanner({t}, {c})");
        }
    }

    public void SetControlsEnabled(bool enabled)
    {
        _controlsEnabled = enabled;
        if (_ready)
            _ = ApplyControlsEnabledAsync(enabled);
    }

    private bool _pendingEmptyHasKnownDevices = true;

    /// <summary>Resets the dashboard to its no-live-status placeholder. <paramref name="hasKnownDevices"/>
    /// should be false only at first launch with nothing ever paired, so the empty state can tell a
    /// brand-new user to open Settings instead of implying a device it just hasn't heard from yet.</summary>
    public void ApplyEmpty(bool hasKnownDevices = true)
    {
        _pendingStatus = null;
        _pendingEmpty = true;
        _pendingEmptyHasKnownDevices = hasKnownDevices;
        if (_ready)
            _ = EvalAsync($"applyEmpty({(hasKnownDevices ? "true" : "false")})");
    }

    public void ApplyStatus(GuardianProtocol.Status status, string? sourceNote = null)
    {
        _pendingStatus = status;
        _pendingEmpty = false;
        _pendingSourceNote = sourceNote;
        if (_ready)
            _ = PushStatusAsync(status, sourceNote);
    }

    private string? _pendingSourceNote;
    private (List<(string Id, string Name)> Devices, string? SelectedId)? _pendingDevices;

    /// <summary>Populates the top-bar device dropdown. Safe to call before the page finishes
    /// loading — the list is applied once ready, same pattern as ApplyStatus/ApplyEmpty.</summary>
    public void SetDevices(IEnumerable<(string Id, string Name)> devices, string? selectedId)
    {
        var list = devices.ToList();
        _pendingDevices = (list, selectedId);
        if (_ready)
            _ = PushDevicesAsync(list, selectedId);
    }

    private Task PushDevicesAsync(List<(string Id, string Name)> devices, string? selectedId)
    {
        var payload = JsonSerializer.Serialize(devices.Select(d => new { id = d.Id, name = d.Name }));
        var sel = JsonSerializer.Serialize(selectedId);
        return EvalAsync($"setDevices({payload}, {sel})");
    }

    /// <summary>Push theme preference + resolved effective theme + polling + key availability into the settings UI.</summary>
    public void ApplySettings(string theme, string effectiveTheme, int pollingSeconds, bool hasLocalKey, string? deviceLabel)
    {
        if (!_ready)
        {
            _pendingSettings = (theme, effectiveTheme, pollingSeconds, hasLocalKey, deviceLabel);
            return;
        }
        _ = PushSettingsAsync(theme, effectiveTheme, pollingSeconds, hasLocalKey, deviceLabel);
    }

    public void ApplyTheme(string theme, string effectiveTheme)
    {
        if (_ready)
            _ = EvalAsync($"applyTheme({JsonSerializer.Serialize(theme)}, {JsonSerializer.Serialize(effectiveTheme)})");
    }

    public void OpenSettingsPanel()
    {
        if (_ready)
            _ = EvalAsync("openSettings()");
    }

    private (string Theme, string Effective, int Polling, bool HasKey, string? Label)? _pendingSettings;

    private Task PushSettingsAsync(string theme, string effectiveTheme, int pollingSeconds, bool hasLocalKey, string? deviceLabel)
    {
        var payload = JsonSerializer.Serialize(new
        {
            theme,
            effectiveTheme,
            pollingSeconds,
            hasLocalKey,
            deviceLabel = deviceLabel ?? "",
        });
        return EvalAsync($"applySettings({payload})");
    }

    private Task ApplyControlsEnabledAsync(bool enabled) =>
        EvalAsync($"setControlsEnabled({(enabled ? "true" : "false")})");

    private Task PushStatusAsync(GuardianProtocol.Status status, string? sourceNote = null)
    {
        var filterPct = Math.Max(0, 100 - (status.FilterUsedTimeHours * 100 / GuardianProtocol.ReplacementTime.FilterHours));
        var bulbPct = Math.Max(0, 100 - (status.UvBulbUsedTimeHours * 100 / GuardianProtocol.ReplacementTime.BulbHours));
        var payload = JsonSerializer.Serialize(new
        {
            power = status.Power,
            wind = status.Wind,
            auto = status.Auto,
            timer = status.Timer,
            uv = status.Uv,
            airQuality = status.AirQuality,
            filterHours = status.FilterUsedTimeHours,
            bulbHours = status.UvBulbUsedTimeHours,
            filterPct,
            bulbPct,
            updated = DateTime.Now.ToString("HH:mm:ss"),
            source = sourceNote ?? "Live from device",
        });
        return EvalAsync($"applyStatus({payload})");
    }

    private async Task EvalAsync(string script)
    {
        try
        {
            if (_web.CoreWebView2 is null) return;
            await _web.ExecuteScriptAsync(script);
        }
        catch
        {
            // WebView may be disposing.
        }
    }
}
