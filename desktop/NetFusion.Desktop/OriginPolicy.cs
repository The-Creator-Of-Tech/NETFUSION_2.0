namespace NetFusion.Desktop;

/// <summary>Policy for the shell, not a substitute for backend authorization.</summary>
internal static class OriginPolicy
{
    internal const string Origin = "http://localhost:3000/";
    internal static bool IsOrigin(string? value)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttp
            && string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase)
            && uri.Port == 3000
            && uri.UserInfo.Length == 0
            && uri.HostNameType == UriHostNameType.Dns;
    }

    internal static bool IsOwnedBlob(string? value) =>
        value is not null && value.StartsWith("blob:", StringComparison.OrdinalIgnoreCase)
        && IsOrigin(value[5..]);

    internal static bool IsDownload(string? value) => IsOrigin(value) || IsOwnedBlob(value);

    internal static bool SelfTest()
    {
        string[] allowed = [Origin, Origin + "login", Origin + "api/report?q=%2F", "http://LOCALHOST:3000/x"];
        string[] denied = ["https://localhost:3000/", "http://127.0.0.1:3000/", "http://[::1]:3000/",
            "http://localhost:3001/", "http://localhost/", "http://localhost.evil.invalid:3000/",
            "http://localhost:3000@evil.invalid/", "http://evil.invalid@localhost:3000/",
            "http://localhost.:3000/", "file:///C:/Windows/win.ini", "data:text/html,hello",
            "javascript:alert(1)", "https://example.invalid/", "about:blank", "blob:http://localhost:3000/id"];
        return allowed.All(IsOrigin) && denied.All(v => !IsOrigin(v))
            && IsDownload("blob:http://localhost:3000/abcd")
            && !IsDownload("blob:https://example.invalid/abcd")
            && !IsDownload("blob:http://localhost:3001/abcd");
    }
}
