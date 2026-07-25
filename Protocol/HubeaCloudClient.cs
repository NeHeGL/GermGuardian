using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace GermGuardianTray.Protocol;

/// <summary>
/// Minimal GermGuardian contents-server client (guardian.hubea.com/air).
/// Needs installId + accessToken from the Hubea SDK (phone backup / getInstallID),
/// not just the app localKey. Commands only reach devices with wifiAccessible=true
/// (gateway or Wi‑Fi link) — pure BLE-only sessions still need a working local link.
/// </summary>
public sealed class HubeaCloudClient : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly string _baseUrl;

    public string InstallId { get; }
    public string AccessToken { get; private set; }

    public HubeaCloudClient(string installId, string accessToken, string? baseUrl = null)
    {
        InstallId = installId;
        AccessToken = accessToken;
        _baseUrl = (baseUrl ?? HubeaAuth.ProductionGuardianBase).TrimEnd('/');
    }

    public void UpdateAccessToken(string accessToken) => AccessToken = accessToken;

    public async Task<JsonDocument> PostAsync(string path, object body, CancellationToken ct = default)
    {
        var json = JsonSerializer.Serialize(body);
        var (auth, date, md5) = HubeaAuth.CreateHeaders(InstallId, AccessToken, "POST", path, json);
        using var req = new HttpRequestMessage(HttpMethod.Post, _baseUrl + path);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        req.Headers.TryAddWithoutValidation("x-hubea-auth", auth);
        req.Headers.TryAddWithoutValidation("x-hubea-date", date);
        if (md5.Length > 0)
        {
            req.Content.Headers.Remove("Content-MD5");
            req.Content.Headers.TryAddWithoutValidation("Content-MD5", md5);
        }
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}: {text}");
        }
        return JsonDocument.Parse(text);
    }

    public Task<JsonDocument> LoginAsync(string username, string password, object userAgent, CancellationToken ct = default)
        => PostAsync("/users/login", new
        {
            installId = InstallId,
            username,
            password,
            userAgent,
            hs = "p",
        }, ct);

    public Task<JsonDocument> ListDevicesAsync(object userAgent, CancellationToken ct = default)
        => PostAsync("/devices/list", new { installId = InstallId, userAgent, hs = "p" }, ct);

    public Task<JsonDocument> ConnectAsync(string jm1UniqueId, object userAgent, CancellationToken ct = default)
        => PostAsync("/connect", new { installId = InstallId, jm1UniqueId, userAgent, hs = "p" }, ct);

    public Task<JsonDocument> StatusAsync(string jm1UniqueId, object userAgent, CancellationToken ct = default)
        => PostAsync("/status", new { installId = InstallId, jm1UniqueId, userAgent, hs = "p" }, ct);

    /// <param name="commandBase64">ASPE message bytes as Base64 (same as hubea.util.toBase64).</param>
    public Task<JsonDocument> CommandAsync(string jm1UniqueId, string commandBase64, object userAgent, CancellationToken ct = default)
        => PostAsync("/command", new
        {
            installId = InstallId,
            jm1UniqueId,
            command = commandBase64,
            userAgent,
            hs = "p",
        }, ct);

    public void Dispose() => _http.Dispose();
}
