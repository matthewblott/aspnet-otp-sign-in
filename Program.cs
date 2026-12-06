using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Dapper;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Data.Sqlite;
using OtpNet;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
  .AddCookie(options =>
  {
    options.LoginPath = "/sign-in";
    options.ExpireTimeSpan = TimeSpan.FromDays(30);
    // The cookie is only valid while its session row still exists.
    options.Events.OnValidatePrincipal = async context =>
    {
      var deviceToken = context.Principal?.FindFirstValue("DeviceToken");
      using var db = Open();
      var count = await db.ExecuteScalarAsync<long>(
        "select count(*) from Sessions where DeviceToken = @deviceToken", new { deviceToken });
      if (count == 0)
      {
        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync();
      }
    };
  });
builder.Services.AddAuthorization();

var app = builder.Build();

if (!File.Exists("app.db"))
{
  using var db = Open();
  db.Execute(File.ReadAllText("schema.sql"));
}

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", (HttpContext http) =>
{
  var email = WebUtility.HtmlEncode(http.User.FindFirstValue(ClaimTypes.Email));
  return Page($"""
    <h1>Signed in</h1>
    <p>Hello, {email}.</p>
    <form method="post" action="/sign-out">
      <button>Sign out</button>
    </form>
    """);
}).RequireAuthorization();

app.MapGet("/sign-in", () => Page("""
  <h1>Sign in</h1>
  <form method="post" action="/sign-in">
    <label>Email <input type="email" name="email" required autofocus></label>
    <button>Send code</button>
  </form>
  """));

app.MapPost("/sign-in", async (HttpContext http) =>
{
  var form = await http.Request.ReadFormAsync();
  var email = form["email"].ToString().Trim().ToLowerInvariant();

  using var db = Open();
  await db.ExecuteAsync(
    "insert into Users (Email) select @email where not exists (select 1 from Users where Email = @email)",
    new { email });
  var user = await db.QuerySingleAsync<User>(
    "select UserId, OtpSecret from Users where Email = @email", new { email });

  var secret = user.OtpSecret;
  if (secret is null)
  {
    secret = Base32Encoding.ToString(KeyGeneration.GenerateRandomKey(20));
    await db.ExecuteAsync(
      "update Users set OtpSecret = @secret, UpdatedAt = current_timestamp where UserId = @UserId",
      new { secret, user.UserId });
  }

  var code = NewTotp(secret).ComputeTotp();
  Console.WriteLine($"OTP for {email}: {code}");

  return VerifyPage(email);
});

app.MapPost("/verify", async (HttpContext http) =>
{
  var form = await http.Request.ReadFormAsync();
  var email = form["email"].ToString();
  var code = form["code"].ToString().Trim();

  using var db = Open();
  var user = await db.QuerySingleOrDefaultAsync<User>(
    "select UserId, OtpSecret from Users where Email = @email", new { email });

  if (user?.OtpSecret is null ||
    !NewTotp(user.OtpSecret).VerifyTotp(code, out _, new VerificationWindow(previous: 1)))
  {
    return VerifyPage(email, "That code is not valid.");
  }

  await db.ExecuteAsync(
    "update Users set OtpEnabled = 1, UpdatedAt = current_timestamp where UserId = @UserId", new { user.UserId });

  var deviceToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
  await db.ExecuteAsync(
    "insert into Sessions (DeviceToken, UserId) values (@deviceToken, @UserId)", new { deviceToken, user.UserId });

  var identity = new ClaimsIdentity(
    [
      new Claim(ClaimTypes.NameIdentifier, user.UserId.ToString()),
        new Claim(ClaimTypes.Email, email),
        new Claim("DeviceToken", deviceToken),
      ],
    CookieAuthenticationDefaults.AuthenticationScheme);
  await http.SignInAsync(new ClaimsPrincipal(identity), new AuthenticationProperties { IsPersistent = true });

  return Results.Redirect("/");
});

app.MapPost("/sign-out", async (HttpContext http) =>
{
  var deviceToken = http.User.FindFirstValue("DeviceToken");
  using var db = Open();
  await db.ExecuteAsync("delete from Sessions where DeviceToken = @deviceToken", new { deviceToken });
  await http.SignOutAsync();
  return Results.Redirect("/sign-in");
}).RequireAuthorization();

app.Run();

// Valid for 5 minutes (plus the previous 5-minute step).
static Totp NewTotp(string secret) => new(Base32Encoding.ToBytes(secret), step: 300);

static SqliteConnection Open()
{
  var db = new SqliteConnection("Data Source=app.db");
  db.Open();
  return db;
}

static IResult VerifyPage(string email, string alert = "")
{
  email = WebUtility.HtmlEncode(email);
  return Page($"""
    <h1>Enter your code</h1>
    <p>We sent a code to {email}.</p>
    <p role="alert">{alert}</p>
    <form method="post" action="/verify">
      <input type="hidden" name="email" value="{email}">
      <label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus></label>
      <button>Sign in</button>
    </form>
    """);
}

static IResult Page(string body) => Results.Content($"""
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>OTP demo</title>
  </head>
  <body>
    <main>
      {body}
    </main>
  </body>
  </html>
  """, "text/html");

record User(long UserId, string? OtpSecret);
