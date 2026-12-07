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
  var email = http.User.FindFirstValue(ClaimTypes.Email);
  var name = WebUtility.HtmlEncode(email ?? "guest");
  var addEmail = email is null ? "<p><a href=\"/add-email\">Add your email</a></p>" : "";
  return Page($"""
    <h1>Signed in</h1>
    <p>Hello, {name}.</p>
    {addEmail}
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
  <form method="post" action="/guest">
    <button>Continue as guest</button>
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

  await StartSession(http, db, user.UserId, email);
  return Results.Redirect("/");
});

// A guest is a user without an email address.
app.MapPost("/guest", async (HttpContext http) =>
{
  using var db = Open();
  var userId = await db.ExecuteScalarAsync<long>("insert into Users default values returning UserId");
  await StartSession(http, db, userId, null);
  return Results.Redirect("/");
});

// A guest adds an email address to their existing user, keeping the same session.
app.MapGet("/add-email", () => AddEmailPage()).RequireAuthorization();

app.MapPost("/add-email", async (HttpContext http) =>
{
  var form = await http.Request.ReadFormAsync();
  var email = form["email"].ToString().Trim().ToLowerInvariant();
  var userId = long.Parse(http.User.FindFirstValue(ClaimTypes.NameIdentifier)!);

  using var db = Open();
  if (await db.ExecuteScalarAsync<long>("select count(*) from Users where Email = @email", new { email }) > 0)
  {
    return AddEmailPage("That email is already in use.");
  }

  var secret = Base32Encoding.ToString(KeyGeneration.GenerateRandomKey(20));
  await db.ExecuteAsync(
    "update Users set OtpSecret = @secret, UpdatedAt = current_timestamp where UserId = @userId and Email is null",
    new { secret, userId });

  Console.WriteLine($"OTP for {email}: {NewTotp(secret).ComputeTotp()}");
  return VerifyPage(email, "", "/add-email/verify");
}).RequireAuthorization();

app.MapPost("/add-email/verify", async (HttpContext http) =>
{
  var form = await http.Request.ReadFormAsync();
  var email = form["email"].ToString();
  var code = form["code"].ToString().Trim();
  var userId = long.Parse(http.User.FindFirstValue(ClaimTypes.NameIdentifier)!);
  var deviceToken = http.User.FindFirstValue("DeviceToken")!;

  using var db = Open();
  var secret = await db.ExecuteScalarAsync<string?>(
    "select OtpSecret from Users where UserId = @userId and Email is null", new { userId });

  if (secret is null || !NewTotp(secret).VerifyTotp(code, out _, new VerificationWindow(previous: 1)))
  {
    return VerifyPage(email, "That code is not valid.", "/add-email/verify");
  }
  if (await db.ExecuteScalarAsync<long>("select count(*) from Users where Email = @email", new { email }) > 0)
  {
    return AddEmailPage("That email is already in use.");
  }

  await db.ExecuteAsync(
    "update Users set Email = @email, OtpEnabled = 1, UpdatedAt = current_timestamp where UserId = @userId",
    new { email, userId });

  // Same device token and session; only the cookie's claims change.
  await SignInCookie(http, userId, deviceToken, email);
  return Results.Redirect("/");
}).RequireAuthorization();

app.MapPost("/sign-out", async (HttpContext http) =>
{
  var userId = http.User.FindFirstValue(ClaimTypes.NameIdentifier);
  var deviceToken = http.User.FindFirstValue("DeviceToken");
  using var db = Open();
  // Deleting a guest also deletes their sessions (on delete cascade).
  await db.ExecuteAsync("delete from Users where UserId = @userId and Email is null", new { userId });
  await db.ExecuteAsync("delete from Sessions where DeviceToken = @deviceToken", new { deviceToken });
  await http.SignOutAsync();
  return Results.Redirect("/sign-in");
}).RequireAuthorization();

app.Run();

static async Task StartSession(HttpContext http, SqliteConnection db, long userId, string? email)
{
  var deviceToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
  await db.ExecuteAsync(
    "insert into Sessions (DeviceToken, UserId) values (@deviceToken, @userId)", new { deviceToken, userId });

  await SignInCookie(http, userId, deviceToken, email);
}

static async Task SignInCookie(HttpContext http, long userId, string deviceToken, string? email)
{
  var claims = new List<Claim>
  {
    new(ClaimTypes.NameIdentifier, userId.ToString()),
    new("DeviceToken", deviceToken),
  };
  if (email is not null) claims.Add(new Claim(ClaimTypes.Email, email));

  var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
  await http.SignInAsync(new ClaimsPrincipal(identity), new AuthenticationProperties { IsPersistent = true });
}

// Valid for 5 minutes (plus the previous 5-minute step).
static Totp NewTotp(string secret) => new(Base32Encoding.ToBytes(secret), step: 300);

static SqliteConnection Open()
{
  var db = new SqliteConnection("Data Source=app.db;Foreign Keys=True");
  db.Open();
  return db;
}

static IResult AddEmailPage(string alert = "") => Page($"""
  <h1>Add your email</h1>
  <p role="alert">{alert}</p>
  <form method="post" action="/add-email">
    <label>Email <input type="email" name="email" required autofocus></label>
    <button>Send code</button>
  </form>
  """);

static IResult VerifyPage(string email, string alert = "", string action = "/verify")
{
  email = WebUtility.HtmlEncode(email);
  return Page($"""
    <h1>Enter your code</h1>
    <p>We sent a code to {email}.</p>
    <p role="alert">{alert}</p>
    <form method="post" action="{action}">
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
