using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace GermGuardianTray.Settings;

/// <summary>
/// App-wide UI preferences (theme, status-poll interval) under %LocalAppData%.
/// </summary>
public sealed class AppSettingsStore
{
    public const string ThemeSystem = "system";
    public const string ThemeLight = "light";
    public const string ThemeDark = "dark";

    private sealed class StoreData
    {
        public string Theme { get; set; } = ThemeSystem;
        public int PollingSeconds { get; set; } = 5;
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly string _path;
    private StoreData _data;

    public AppSettingsStore(string? path = null)
    {
        _path = path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "GermGuardianTray",
            "appsettings.json");
        _data = Load();
        Normalize();
    }

    /// <summary>system | light | dark. Default system.</summary>
    public string Theme
    {
        get => _data.Theme;
        set
        {
            _data.Theme = NormalizeTheme(value);
            Save();
        }
    }

    /// <summary>Background status-poll interval in seconds (clamped 2–30). Default 5.</summary>
    public int PollingSeconds
    {
        get => _data.PollingSeconds;
        set
        {
            _data.PollingSeconds = Math.Clamp(value, 2, 30);
            Save();
        }
    }

    /// <summary>Resolved light/dark for painting (system follows Windows AppsUseLightTheme).</summary>
    public string EffectiveTheme => Theme == ThemeSystem
        ? (IsWindowsLightTheme() ? ThemeLight : ThemeDark)
        : Theme;

    public static bool IsWindowsLightTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            var v = key?.GetValue("AppsUseLightTheme");
            return v is int i && i == 1;
        }
        catch
        {
            return false;
        }
    }

    private void Normalize()
    {
        _data.Theme = NormalizeTheme(_data.Theme);
        _data.PollingSeconds = Math.Clamp(_data.PollingSeconds <= 0 ? 5 : _data.PollingSeconds, 2, 30);
    }

    private static string NormalizeTheme(string? value) =>
        value is ThemeLight or ThemeDark or ThemeSystem ? value : ThemeSystem;

    private StoreData Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var loaded = JsonSerializer.Deserialize<StoreData>(File.ReadAllText(_path), JsonOptions);
                if (loaded is not null) return loaded;
            }
        }
        catch { /* best-effort */ }
        return new StoreData();
    }

    private void Save()
    {
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(_path, JsonSerializer.Serialize(_data, JsonOptions));
        }
        catch { /* best-effort */ }
    }
}
