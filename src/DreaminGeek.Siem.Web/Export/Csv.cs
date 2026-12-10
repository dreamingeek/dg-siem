using System.Text;

namespace DreaminGeek.Siem.Web.Export;

/// <summary>CSV (RFC 4180) for exports, safe to open in Excel.</summary>
public static class Csv
{
    /// <summary>
    /// One field. Quoted when it holds a comma, quote or line break. Log data can hold anything, so a value Excel would
    /// run as a formula (starting with = + - @, tab or carriage return) gets a leading apostrophe.
    /// </summary>
    public static string Field(string? value)
    {
        value ??= string.Empty;
        if (value.Length > 0 && value[0] is '=' or '+' or '-' or '@' or '\t' or '\r' && !IsNumber(value))
        {
            value = "'" + value;
        }
        return value.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : value;
    }

    public static string Line(IEnumerable<string?> fields) => string.Join(',', fields.Select(Field)) + "\r\n";

    /// <summary>The header row: column names like <c>@timestamp</c> are ours, not log data, so they're left as they are.</summary>
    public static string Header(IEnumerable<string> columns) =>
        string.Join(',', columns.Select(c => c.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? "\"" + c.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : c)) + "\r\n";

    /// <summary>"-12.5" is a number, not a formula.</summary>
    private static bool IsNumber(string value) =>
        double.TryParse(value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _);

    /// <summary>UTF-8 with a byte-order mark, so Excel reads accented names correctly.</summary>
    public static readonly Encoding Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);

    /// <summary>A file name like <c>dg-siem-search-20261210-1305.csv</c>.</summary>
    public static string FileName(string what, string extension) =>
        $"dg-siem-{what}-{DateTime.UtcNow:yyyyMMdd-HHmm}.{extension}";
}
