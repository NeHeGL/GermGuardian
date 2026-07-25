using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace GermGuardianTray.Protocol;

/// <summary>
/// Hubea / GermGuardian cloud request signing — reverse-engineered from
/// <c>HDKHubeaAuth</c> in the iOS binary (<c>oem4guardiantech</c> 2.21.4).
///
/// ObjC <c>createSignature:httpMethod:md5:…</c>: the unlabeled first argument is the
/// HMAC <b>key</b> (accessToken), not a field of the signed string. Verified by matching
/// Proxyman capture flow <c>0A2C3A74</c> (<c>/bcnapp/users/registerDeviceTokenSync</c>).
///
/// Algorithm:
/// <code>
///   date = UTC now formatted as: EEE, dd MMM yyyy HH:mm:ss +0000  (en_US)
///   stringToSign =
///       httpMethod + "\n" + contentMd5 + "\n" + contentType + "\n" + date + "\n" + path
///       + (contentService is null/empty ? "" : ("\n" + contentService));
///   signature = Base64(HMAC-SHA256(UTF8(accessToken), UTF8(stringToSign)));
///   x-hubea-auth = installId + ":" + signature;
///   x-hubea-date = date;
/// </code>
/// Path is the app path only (e.g. <c>/devices/list</c>, <c>/users/…</c>) — strip
/// <c>/air</c> or <c>/bcnapp</c> prefixes. Guardian contents server uses
/// contentService = <c>guardian</c>; bcnapp omits it.
/// Content-MD5 for POST is the Base64 MD5 of the raw body bytes (empty for GET).
/// Note: production hosts (<c>guardian.hubea.com</c>, <c>hubea.mybeaconid.com</c>) are
/// NXDOMAIN / no A records as of 2026-07 — signing works; live cloud control does not.
/// </summary>
public static class HubeaAuth
{
    public const string GuardianContentService = "guardian";
    public const string ProductionGuardianBase = "https://guardian.hubea.com/air";

    private static readonly CultureInfo EnUs = CultureInfo.GetCultureInfo("en-US");

    public static string FormatHubeaDate(DateTimeOffset utc)
        => utc.ToUniversalTime().ToString("ddd, dd MMM yyyy HH:mm:ss +0000", EnUs);

    public static string ContentMd5Base64(string body)
    {
        if (string.IsNullOrEmpty(body)) return "";
        var hash = MD5.HashData(Encoding.UTF8.GetBytes(body));
        return Convert.ToBase64String(hash);
    }

    public static string BuildStringToSign(
        string httpMethod,
        string contentMd5,
        string contentType,
        string xHubeaDate,
        string path,
        string? contentService)
    {
        var suffix = string.IsNullOrEmpty(contentService) ? "" : "\n" + contentService;
        return $"{httpMethod}\n{contentMd5}\n{contentType}\n{xHubeaDate}\n{path}{suffix}";
    }

    public static string Sign(string accessToken, string stringToSign)
    {
        var key = Encoding.UTF8.GetBytes(accessToken);
        var data = Encoding.UTF8.GetBytes(stringToSign);
        var mac = HMACSHA256.HashData(key, data);
        return Convert.ToBase64String(mac);
    }

    public static string FormatAuthHeader(string installId, string signature)
        => $"{installId}:{signature}";

    /// <summary>Build the two Hubea headers for an authenticated request.</summary>
    public static (string Auth, string Date, string ContentMd5) CreateHeaders(
        string installId,
        string accessToken,
        string httpMethod,
        string path,
        string? jsonBody,
        string? contentService = GuardianContentService,
        DateTimeOffset? utcNow = null)
    {
        var method = httpMethod.ToUpperInvariant();
        var contentType = method == "GET" || string.IsNullOrEmpty(jsonBody) ? "" : "application/json";
        var md5 = method == "GET" || string.IsNullOrEmpty(jsonBody) ? "" : ContentMd5Base64(jsonBody!);
        var date = FormatHubeaDate(utcNow ?? DateTimeOffset.UtcNow);
        var toSign = BuildStringToSign(method, md5, contentType, date, path, contentService);
        var signature = Sign(accessToken, toSign);
        return (FormatAuthHeader(installId, signature), date, md5);
    }
}
