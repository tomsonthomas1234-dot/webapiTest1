using Npgsql;
using Precursori.Shared.Auth;
using Precursori.Shared.Protocol;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// Il segreto e condiviso col game server: lui non interroga il database a ogni
// handshake, gli basta verificare la firma. Va cambiato in produzione, ed e per
// questo che il valore di default urla.
string secret = builder.Configuration["Auth:Secret"] ?? "CAMBIAMI-segreto-di-sviluppo";
string connString = builder.Configuration["Postgres"]
    ?? "Host=localhost;Port=5432;Database=precursori;Username=postgres;Password=postgres";
var tokenLifetime = TimeSpan.FromDays(7);

// Una sola sorgente per tutta la vita del processo, cioe' un solo pool di
// connessioni. Prima se ne costruiva una nuova a ogni richiesta: ogni accesso
// apriva una connessione fresca col database, e sotto carico (le prove sulle
// regole, P11) ogni tanto l'apertura restava appesa 15 secondi e l'accesso
// finiva in errore 500. Col pool le connessioni gia' aperte si riusano.
var db = new NpgsqlDataSourceBuilder(connString).Build();

if (secret.StartsWith("CAMBIAMI"))
    app.Logger.LogWarning("Auth:Secret non configurato: sto usando il segreto di sviluppo");

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
app.MapGet("/version", () => Results.Ok(new { protocol = ProtocolConstants.ProtocolVersion }));

app.MapPost("/auth/register", async (Credentials c) =>
{
    var bad = Validate(c);
    if (bad != null) return Results.BadRequest(new { error = bad });

    // Il vincolo di unicita sul nome sta nel database, non qui: due
    // registrazioni simultanee dello stesso nome supererebbero qualunque
    // controllo fatto prima dell'inserimento.
    try
    {
        await using var cmd = db.CreateCommand(
            "INSERT INTO accounts (name, password_hash) VALUES ($1, $2) RETURNING id");
        cmd.Parameters.AddWithValue(c.Name.Trim());
        cmd.Parameters.AddWithValue(Passwords.Hash(c.Password));

        long id = (long)(await cmd.ExecuteScalarAsync())!;
        return Results.Ok(new
        {
            token = AuthTokens.Issue(secret, id, c.Name.Trim(), tokenLifetime),
            name = c.Name.Trim(),
        });
    }
    catch (PostgresException e) when (e.SqlState == "23505")
    {
        return Results.Conflict(new { error = "nome gia in uso" });
    }
});

app.MapPost("/auth/login", async (Credentials c) =>
{
    if (string.IsNullOrWhiteSpace(c.Name) || string.IsNullOrEmpty(c.Password))
        return Results.BadRequest(new { error = "nome e password sono obbligatori" });

    await using var cmd = db.CreateCommand(
        "SELECT id, name, password_hash FROM accounts WHERE lower(name) = lower($1)");
    cmd.Parameters.AddWithValue(c.Name.Trim());

    long id; string name, hash;
    await using (var r = await cmd.ExecuteReaderAsync())
    {
        // Stessa risposta per utente inesistente e password sbagliata:
        // distinguerle direbbe a chiunque quali nomi esistono.
        if (!await r.ReadAsync()) return Results.Unauthorized();
        id = r.GetInt64(0);
        name = r.GetString(1);
        hash = r.GetString(2);
    }

    if (!Passwords.Verify(c.Password, hash)) return Results.Unauthorized();

    await using (var upd = db.CreateCommand("UPDATE accounts SET last_login_at = now() WHERE id = $1"))
    {
        upd.Parameters.AddWithValue(id);
        await upd.ExecuteNonQueryAsync();
    }

    return Results.Ok(new { token = AuthTokens.Issue(secret, id, name, tokenLifetime), name });
});

// La porta si cambia solo per tenere un secondo server acceso insieme a quello
// vero (tools\bot.ps1).
app.Run($"http://0.0.0.0:{builder.Configuration["Porta"] ?? "5080"}");

static string? Validate(Credentials c)
{
    if (string.IsNullOrWhiteSpace(c.Name)) return "nome obbligatorio";
    var n = c.Name.Trim();
    if (n.Length < 3 || n.Length > 20) return "il nome deve stare fra 3 e 20 caratteri";
    if (n.Contains('|')) return "il nome non puo contenere |";
    if (string.IsNullOrEmpty(c.Password) || c.Password.Length < 6)
        return "la password deve essere di almeno 6 caratteri";
    return null;
}

public sealed record Credentials(string Name, string Password);
