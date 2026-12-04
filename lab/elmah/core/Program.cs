// Lab app for the Sussus check elmah-log-exposed, ElmahCore variant.
// ELMAH_MODE: open (services.AddElmah() with its defaults: OnPermissionCheck lets
// everyone in), cookie (cookie authentication registered, OnPermissionCheck =
// authenticated user: 302 to the login page), deny (OnPermissionCheck = false and
// no authentication registered: ChallengeAsync throws, 500, and ElmahCore logs it).
// XmlFileErrorLog in /var/lib/elmah: the default MemoryErrorLog keeps only 15
// entries, and the 404s a lab scan causes would push the planted errors out. Three
// errors are planted at the first start-up by requests from 127.0.0.1 carrying a
// cookie and a query canary.
using System.Net;
using ElmahCore;
using ElmahCore.Mvc;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http.Features;

var mode = Environment.GetEnvironmentVariable("ELMAH_MODE") ?? "open";
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://0.0.0.0:8080");
builder.Logging.ClearProviders();

const string LogPath = "/var/lib/elmah";
if (mode == "cookie")
{
    builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
    builder.Services.AddAuthorization();
    builder.Services.AddElmah<XmlFileErrorLog>(o =>
    {
        o.LogPath = LogPath;
        o.OnPermissionCheck = ctx => ctx.User.Identity?.IsAuthenticated == true;
    });
}
else if (mode == "deny")
{
    builder.Services.AddElmah<XmlFileErrorLog>(o =>
    {
        o.LogPath = LogPath;
        o.OnPermissionCheck = ctx => false;
    });
}
else
{
    builder.Services.AddElmah<XmlFileErrorLog>(o => o.LogPath = LogPath);  // permission: default
}

var app = builder.Build();

// Every request, for the lab test, in the format of the lab's nginx logs:
// client "METHOD target PROTOCOL" status.
var logLock = new object();
app.Use(async (ctx, next) =>
{
    var status = 0;
    try
    {
        await next();
        status = ctx.Response.StatusCode;
    }
    catch
    {
        status = 500;
        throw;
    }
    finally
    {
        var ip = ctx.Connection.RemoteIpAddress;
        if (ip is not null && ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var target = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget ?? ctx.Request.Path.Value;
        var line = $"{ip} \"{ctx.Request.Method} {target} {ctx.Request.Protocol}\" {status}\n";
        lock (logLock) File.AppendAllText("/tmp/access.log", line);
    }
});

if (mode == "cookie")
{
    app.UseAuthentication();
    app.UseAuthorization();
}
app.UseElmah();

// Any method, so that no scanner request to / ends in a logged 405.
app.Map("/", () => Results.Text("lab-elmah-core " + mode, "text/plain"));
app.MapGet("/boom", (HttpContext ctx) =>
{
    throw new InvalidOperationException("CANARY-ELMAH-MESSAGE-" + ctx.Request.Query["n"]);
});
// The error count for the healthcheck and the lab test's state snapshot, on
// loopback only. Others get a typed 404, which ElmahCore does not log.
app.MapGet("/lab-count", async (HttpContext ctx, ErrorLog log) =>
{
    if (ctx.Connection.RemoteIpAddress is null || !IPAddress.IsLoopback(ctx.Connection.RemoteIpAddress))
        return Results.Text("not found\n", "text/plain", statusCode: 404);
    // One call for the whole log: the first argument is an offset in 2.x and a page
    // index in 1.x. XmlFileErrorLog does not cap the page size.
    var entries = new List<ErrorLogEntry>();
    var total = await log.GetErrorsAsync(0, 1000000, entries);
    var lines = entries.Select(e => $"{e.Id} {e.Error.StatusCode} {e.Error.Type} {e.Error.ServerVariables["Path"]}");
    return Results.Text($"total={total}\n" + string.Join("\n", lines) + "\n", "text/plain");
});

// Planted once per container, like classic's /tmp/planted: a restarted container
// (docker restart, WSL's idle shutdown then `up -d`) keeps its log and plants nothing.
app.Lifetime.ApplicationStarted.Register(() => Task.Run(async () =>
{
    var entries = new List<ErrorLogEntry>();
    await app.Services.GetRequiredService<ErrorLog>().GetErrorsAsync(0, 1000000, entries);
    if (entries.Any(e => e.Error.ServerVariables["Path"] == "/boom")) return;
    using var http = new HttpClient();
    for (var i = 1; i <= 3; i++)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:8080/boom?n={i}&token=CANARY-ELMAH-QUERY");
        req.Headers.Add("Cookie", "session=CANARY-ELMAH-COOKIE");
        try { await http.SendAsync(req); } catch { }
    }
}));

app.Run();
