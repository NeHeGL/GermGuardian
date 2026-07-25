using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace GermGuardianTray.Protocol;

/// <summary>
/// Zeemote IoTS CRAM client (endpointKind=1 → https://a.iots.net/imper).
/// Used for the first f004/f005 challenge exchange before localKey selectKey.
/// </summary>
public sealed class IotsCramClient : IDisposable
{
    public const string DefaultUrl = "https://a.iots.net/imper";
    /// <summary>Proxyman 2026-07-24: getRegistryModeData posts to /setup (not /imper) and
    /// returns a raw ~32-byte body that is written to BLE f010.</summary>
    public const string SetupUrl = "https://a.iots.net/setup";
    private const string ApiVersion = "20141224";

    /// <summary>Version string the real app uses specifically for generateLocalKey/decryptLocalKey
    /// (confirmed via disassembly of ZEBleHFunction's setNewLocalKeyNotThreadSafe:/
    /// getLocalKeyNotThreadSafe: - distinct from the CRAM challenge's "20141224").</summary>
    private const string KeyOpsApiVersion = "20140716";

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly string _url;

    public IotsCramClient(string? url = null) => _url = url ?? DefaultUrl;

    public sealed record ChallengeResult(byte[] ServerResponse, byte[] ServerChallenge);

    public async Task<ChallengeResult> GetChallengeAsync(
        string masterUuid,
        byte[] deviceChallenge,
        CancellationToken ct = default)
    {
        using var doc = await PostAsync(masterUuid, "getChallenge", new Dictionary<string, object>
        {
            ["deviceChallenge"] = ToHex(deviceChallenge),
        }, ct);
        var root = doc.RootElement;
        var serverResponse = RequireHexField(root, "serverResponse");
        var serverChallenge = RequireHexField(root, "serverChallenge");
        return new ChallengeResult(serverResponse, serverChallenge);
    }

    public async Task VerifyResponseAsync(
        string masterUuid,
        byte[] serverChallenge,
        byte[] deviceResponse,
        CancellationToken ct = default)
    {
        using var doc = await PostAsync(masterUuid, "verifyResponse", new Dictionary<string, object>
        {
            ["serverChallenge"] = ToHex(serverChallenge),
            ["deviceResponse"] = ToHex(deviceResponse),
        }, ct);
        if (doc.RootElement.TryGetProperty("result", out var result) &&
            result.GetString() is { } s &&
            s.Equals("OK", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }
        throw new InvalidOperationException($"IoTS verifyResponse unexpected body: {doc.RootElement}");
    }

    /// <summary>
    /// Recovers the plaintext localKey for a device that already has one, from the encrypted
    /// blob the device itself only ever hands out over BLE. Mirrors the real
    /// ZEBleHFunction.getLocalKeyNotThreadSafe:localKeyId:keySelect:username:password: -
    /// confirmed via disassembly, not guessed: request "data" is base64, response "key" is a
    /// hex string (decoded via strtoul, NOT base64 - asymmetric, verified from the binary).
    ///
    /// Proxyman 2026-07-24 ID 414: live phone posts this to <see cref="SetupUrl"/> (/setup),
    /// not /imper. Response shape:
    /// <c>{"keyId":1,"key":"&lt;32 hex&gt;","measuredPower":127}</c> (Content-Length 72 for
    /// a 16-byte key).
    /// </summary>
    public async Task<byte[]> DecryptLocalKeyAsync(
        string masterUuid,
        byte[] encryptedBlob,
        int expectedKeyId,
        CancellationToken ct = default)
    {
        var body = new Dictionary<string, object>
        {
            ["data"] = Convert.ToBase64String(encryptedBlob),
            ["masterUUID"] = masterUuid,
            ["request"] = "decryptLocalKey",
            ["version"] = KeyOpsApiVersion,
        };
        var json = JsonSerializer.Serialize(body);
        using var req = new HttpRequestMessage(HttpMethod.Post, SetupUrl);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        req.Headers.Accept.ParseAdd("*/*");
        req.Headers.UserAgent.ParseAdd("oem4guardiantech/0000 CFNetwork/3890.100.1 Darwin/27.0.0");
        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"IoTS HTTP {(int)resp.StatusCode}: {text}");
        }
        using var doc = JsonDocument.Parse(text);
        var root = doc.RootElement;
        if (root.TryGetProperty("keyId", out var keyIdEl) && keyIdEl.TryGetInt32(out var keyId) &&
            keyId != expectedKeyId)
        {
            throw new InvalidOperationException($"IoTS decryptLocalKey keyId mismatch: expected {expectedKeyId}, got {keyId}");
        }
        return RequireHexField(root, "key");
    }

    /// <summary>
    /// Mints a brand-new localKey for a device that has never been paired by anyone yet. Mirrors
    /// ZEBleHFunction.setNewLocalKeyNotThreadSafe:localKeyId:username:password: (confirmed via
    /// disassembly - see the "MAJOR CORRECTION" section of the pairing plan doc): request body
    /// is {"version":"20140716","request":"generateLocalKey","masterUUID":...,"keyId":...,
    /// "central":...}. On HTTP 200 the real app takes the key bytes from the response and
    /// carousel-writes them to BLE f012 (fixedBlockSize 16) - this method only performs the
    /// server half; the caller is responsible for that BLE write.
    ///
    /// UNVERIFIED: unlike <see cref="DecryptLocalKeyAsync"/> (proven end-to-end against the one
    /// real, already-paired 000D932B unit), this has never been exercised against the live
    /// server or a real device - there's no second, never-paired unit available to test the BLE
    /// half against. The response field shape below is inferred by analogy to
    /// <see cref="DecryptLocalKeyAsync"/>'s proven <c>{"keyId":...,"key":"&lt;hex&gt;",...}</c>
    /// shape, not confirmed via a live capture of a real generateLocalKey response.
    /// </summary>
    public async Task<byte[]> GenerateLocalKeyAsync(
        string masterUuid,
        int keyId,
        string central,
        CancellationToken ct = default)
    {
        var body = new Dictionary<string, object>
        {
            ["masterUUID"] = masterUuid,
            ["keyId"] = keyId,
            ["central"] = central,
            ["request"] = "generateLocalKey",
            ["version"] = KeyOpsApiVersion,
        };
        var json = JsonSerializer.Serialize(body);
        using var req = new HttpRequestMessage(HttpMethod.Post, SetupUrl);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        req.Headers.Accept.ParseAdd("*/*");
        req.Headers.UserAgent.ParseAdd("oem4guardiantech/0000 CFNetwork/3890.100.1 Darwin/27.0.0");
        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"IoTS HTTP {(int)resp.StatusCode}: {text}");
        }
        using var doc = JsonDocument.Parse(text);
        var root = doc.RootElement;
        if (root.TryGetProperty("keyId", out var keyIdEl) && keyIdEl.TryGetInt32(out var returnedKeyId) &&
            returnedKeyId != keyId)
        {
            throw new InvalidOperationException($"IoTS generateLocalKey keyId mismatch: expected {keyId}, got {returnedKeyId}");
        }
        return RequireHexField(root, "key");
    }

    /// <summary>
    /// Enters registration mode - mirrors ZEBleHFunction.startRegistration:password: (the real
    /// implementation behind JS's _waitStartRegistration). Confirmed via disassembly: unlike
    /// every other IoTS request here, the response is NOT JSON - the raw HTTP response body is
    /// relayed byte-for-byte to the device (writeMultiPacketCommand: -> f010, carousel-chunked),
    /// so this returns raw bytes rather than going through PostAsync's JSON parsing.
    ///
    /// Proxyman 2026-07-24 live phone shape (IDs 403/404): POST https://a.iots.net/setup with a
    /// minimal body (no clientInformation), version 20140716, ~127 B request → ~32 B binary
    /// response. <paramref name="central"/> is e.g. <c>i:iPhone17,2</c> or <c>i:PC</c>.
    /// </summary>
    public async Task<byte[]> GetRegistryModeDataAsync(string masterUuid, string central, CancellationToken ct = default)
    {
        // Phone body is minimal — BuildRequest's clientInformation bloated /imper posts and
        // likely contributed to HTTP 400 when we hit the wrong path.
        var body = new Dictionary<string, object>
        {
            ["masterUUID"] = masterUuid,
            ["central"] = central,
            ["request"] = "getRegistryModeData",
            ["version"] = KeyOpsApiVersion,
        };
        var json = JsonSerializer.Serialize(body);
        using var req = new HttpRequestMessage(HttpMethod.Post, SetupUrl);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        req.Headers.Accept.ParseAdd("*/*");
        // Proxyman ID 403 (2026-07-24): exact phone UA.
        req.Headers.UserAgent.ParseAdd("oem4guardiantech/0000 CFNetwork/3890.100.1 Darwin/27.0.0");
        using var resp = await _http.SendAsync(req, ct);
        var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(
                $"IoTS HTTP {(int)resp.StatusCode}: {Encoding.UTF8.GetString(bytes)}");
        }
        return bytes;
    }

    private async Task<JsonDocument> PostAsync(
        string masterUuid,
        string request,
        Dictionary<string, object> extra,
        CancellationToken ct,
        string? apiVersion = null)
    {
        using var req = BuildRequest(masterUuid, request, extra, apiVersion);
        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"IoTS HTTP {(int)resp.StatusCode}: {text}");
        }
        return JsonDocument.Parse(text);
    }

    private HttpRequestMessage BuildRequest(
        string masterUuid,
        string request,
        Dictionary<string, object>? extra,
        string? apiVersion)
    {
        var body = new Dictionary<string, object>
        {
            ["version"] = apiVersion ?? ApiVersion,
            ["request"] = request,
            ["masterUUID"] = masterUuid,
            ["clientInformation"] = new Dictionary<string, string>
            {
                // Proxyman 2026-07-24 phone uses "i:iPhone17,2"; keep the i: prefix.
                ["model"] = "i:PC",
                ["osVersion"] = "Windows",
                ["sdkVersion"] = "i:1.6.4.",
            },
        };
        if (extra is not null)
        {
            foreach (var (k, v) in extra)
            {
                body[k] = v;
            }
        }

        var json = JsonSerializer.Serialize(body);
        var req = new HttpRequestMessage(HttpMethod.Post, _url);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        // a.iots.net rejects HttpClient's empty/default identity at its HTTP edge.
        // Match the live Python urllib client that is proven to work against /imper.
        req.Headers.UserAgent.ParseAdd("Python-urllib/3.14");
        return req;
    }

    /// <summary>Lowercase hex, one byte at a time (matches ZE encode helper).</summary>
    public static string ToHex(byte[] data)
    {
        var sb = new StringBuilder(data.Length * 2);
        foreach (var b in data)
        {
            sb.Append(b.ToString("x2"));
        }
        return sb.ToString();
    }

    private static byte[] RequireHexField(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var el) || el.GetString() is not { Length: > 0 } hex)
        {
            throw new InvalidOperationException($"IoTS response missing {name}");
        }
        return Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal));
    }

    public void Dispose() => _http.Dispose();
}
