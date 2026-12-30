import https from "node:https";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import path from "path";

const clientId = process.env.MS_CLIENT_ID;
const clientSecret = process.env.MS_CLIENT_SECRET;
if (!clientId) {
  throw new Error("Set the MS_CLIENT_ID environment variable");
}

const redirectUri = "https://localhost:3000";
const scopes = "User.Read Mail.Read offline_access";
const authority = "https://login.microsoftonline.com/common";

// 1. Generate PKCE values
const codeVerifier = crypto.randomBytes(64).toString("base64url");

const codeChallenge = crypto
  .createHash("sha256")
  .update(codeVerifier)
  .digest("base64url");

const state = crypto.randomBytes(32).toString("base64url");

// 2. Construct Microsoft authorization URL
const authorizationUrl = new URL(
  `${authority}/oauth2/v2.0/authorize`
);

authorizationUrl.search = new URLSearchParams({
  client_id: clientId,
  response_type: "code",
  redirect_uri: redirectUri,
  response_mode: "query",
  login_hint: "",
  scope: scopes,
  state,
  code_challenge: codeChallenge,
  code_challenge_method: "S256",
  prompt: "select_account"
}).toString();

const tlsConfig = {
    key: readFileSync(path.join(import.meta.dirname, "ecdsa.key")),
    cert: readFileSync(path.join(import.meta.dirname, "ecdsa.crt"))
}
// 3. Receive the authorization code
const server = https.createServer(tlsConfig, async (req, res) => {

  const callback = new URL(req.url, redirectUri);

  if (callback.pathname !== "/") {
    res.writeHead(404).end("Not found");
    return;
  }

  const error = callback.searchParams.get("error");
  if (error) {
    console.error("Microsoft login error:", error);
    res.writeHead(400).end("Microsoft login failed");
    server.close();
    return;
  }

  if (callback.searchParams.get("state") !== state) {
    res.writeHead(400).end("Invalid OAuth state");
    server.close();
    return;
  }

  const code = callback.searchParams.get("code");
  if (!code) {
    res.writeHead(400).end("Missing authorization code");
    server.close();
    return;
  }

  try {
    // 4. Exchange the code + PKCE verifier for tokens
    const tokenResponse = await fetch(
      `${authority}/oauth2/v2.0/token`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_id: clientId,
          client_secret: clientSecret,
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
          scope: scopes
        })
      }
    );

    const tokens = await tokenResponse.json();

    if (!tokenResponse.ok) {
      throw new Error(
        tokens.error_description ?? "Token exchange failed"
      );
    }

    // This is your Bearer token!
    const accessToken = tokens.access_token;

    // A refresh token may also be returned
    const refreshToken = tokens.refresh_token;

    console.log("Access token obtained successfully");
    console.log("Expires in:", tokens.expires_in, "seconds");
    console.log("Refresh token received:", Boolean(refreshToken));

    // 5. Fetch folders from Microsoft Graph
    const graphResponse = await fetch(
      "https://graph.microsoft.com/v1.0/me/mailFolders",
      {
        headers: {
          Authorization: `Bearer ${accessToken}`
        }
      }
    );

    const folders = await graphResponse.json();

    if (!graphResponse.ok) {
      throw new Error(JSON.stringify(folders));
    }

    console.log("\nOutlook folders:");
    console.table(
      folders.value.map(folder => ({
        id: folder.id,
        name: folder.displayName
      }))
    );

    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8"
    });
    res.end("Outlook connected successfully. Check your terminal.");

  } catch (err) {
    console.error(err);
    res.writeHead(500).end("Authentication failed. Check terminal.");
  } finally {
    server.close();
  }
});

server.listen(3000, "localhost", () => {
  console.log("Open this URL to sign in:\n");
  console.log(authorizationUrl.toString());
});

