// Personal Zepp MCP - secured Cloudflare deployment

import OAuthProvider, {
  type OAuthHelpers,
} from "@cloudflare/workers-oauth-provider"

import { Hono } from "hono"
import { McpServer } from "@modelcontextprotocol/server"
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server"
import { CfWorkerJsonSchemaValidator } from "@modelcontextprotocol/server/validators/cf-worker"
import { registerTools } from "./tools"
import { ZeppClient } from "./zepp/client"

interface Env {
  ZEPP_KV: KVNamespace
  OAUTH_KV: KVNamespace
  ZEPP_EMAIL: string
  ZEPP_PASSWORD: string
  GOOGLE_CLIENT_ID: string
  GOOGLE_CLIENT_SECRET: string
  ALLOWED_EMAIL: string
  OAUTH_PROVIDER: OAuthHelpers
}

const BASE_URL =
  "https://zepp-mcp.mattshill1.workers.dev"

const CALLBACK_URL = `${BASE_URL}/callback`

function escapeHtml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    char => `&#${char.charCodeAt(0)};`
  )
}

function createServer(env: Env): McpServer {
  const server = new McpServer(
    {
      name: "zepp-mcp",
      version: "1.0.0",
    },
    {
      jsonSchemaValidator:
        new CfWorkerJsonSchemaValidator(),
    }
  )

  const client = new ZeppClient(
    env.ZEPP_KV,
    env.ZEPP_EMAIL,
    env.ZEPP_PASSWORD
  )

  registerTools(server, client)

  return server
}

const app = new Hono<{ Bindings: Env }>()

app.get("/oauth-check", c => {
  const id = c.env.GOOGLE_CLIENT_ID || ""
  const cleanId = id.trim()
  const valid =
    /^\d+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/

  c.header("Cache-Control", "no-store")

  return c.json({
    client_id_configured: Boolean(id),
    client_id_format_valid: valid.test(cleanId),
    client_id: valid.test(cleanId)
      ? cleanId
      : "Invalid or missing",
    client_id_length: id.length,
    whitespace_detected: id !== cleanId,
    client_secret_configured:
      Boolean(c.env.GOOGLE_CLIENT_SECRET),
    allowed_email_configured:
      Boolean(c.env.ALLOWED_EMAIL),
  })
})

app.get("/", c => {
  return c.json({
    name: "zepp-mcp",
    status: "running",
    authentication: "required",
  })
})

app.get("/authorize", async c => {
  const oauth = c.env.OAUTH_PROVIDER

  const request = await oauth.parseAuthRequest(
    c.req.raw
  )

  const details = await oauth.describeConsent(
    request
  )

  const consent = await oauth.beginConsent(
    request
  )

  const name = escapeHtml(details.clientName)
  const host = escapeHtml(details.redirectHost)
  const handle = escapeHtml(consent.handle)
  const domain = details.clientDomain
    ? escapeHtml(details.clientDomain)
    : "Unverified client name"

  consent.headers.set(
    "Content-Type",
    "text/html; charset=utf-8"
  )

  consent.headers.set(
    "Referrer-Policy",
    "no-referrer"
  )

  return new Response(`
    <!doctype html>
    <html>
      <head>
        <title>Personal Zepp MCP</title>
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <style>
          body {
            font-family: system-ui, sans-serif;
            max-width: 480px;
            margin: 60px auto;
            padding: 24px;
            line-height: 1.6;
          }
          button {
            padding: 12px 20px;
            margin: 8px 4px;
            cursor: pointer;
          }
        </style>
      </head>
      <body>
        <h1>Personal Zepp MCP</h1>
        <p>Application: <strong>${name}</strong></p>
        <p>Client identity: ${domain}</p>
        <p>Redirect destination: ${host}</p>
        <p>This application is requesting access
           to your personal Zepp fitness data.</p>
        <p>Continue only if you initiated this
           connection and trust the destination.</p>
        <form method="post" action="/authorize">
          <input type="hidden" name="handle"
                 value="${handle}">
          <button name="decision" value="approve">
            Continue with Google
          </button>
          <button name="decision" value="deny">
            Cancel
          </button>
        </form>
      </body>
    </html>
  `, {
    headers: consent.headers,
  })
})

app.post("/authorize", async c => {
  const oauth = c.env.OAUTH_PROVIDER
  const form = await c.req.raw.formData()
  const handle = String(form.get("handle") || "")

  if (form.get("decision") !== "approve") {
    const denied = await oauth.denyConsent(
      c.req.raw,
      handle
    )

    return new Response(null, {
      status: 302,
      headers: denied.headers,
    })
  }

  const approved = await oauth.approveConsent(
    c.req.raw,
    handle
  )

  const verifier =
    crypto.randomUUID() + crypto.randomUUID()

  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  )

  const challenge = btoa(
    String.fromCharCode(...new Uint8Array(digest))
  )
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")

  const upstream = await oauth.beginUpstream(
    approved.request,
    {
      data: { verifier },
      headers: approved.headers,
    }
  )

  const url = new URL(
    "https://accounts.google.com/o/oauth2/v2/auth"
  )

  url.search = new URLSearchParams({
    client_id: c.env.GOOGLE_CLIENT_ID,
    redirect_uri: CALLBACK_URL,
    response_type: "code",
    scope: "openid email profile",
    state: upstream.state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "select_account",
  }).toString()

  upstream.headers.set("Location", url.toString())

  return new Response(null, {
    status: 302,
    headers: upstream.headers,
  })
})

app.get("/callback", async c => {
  const oauth = c.env.OAUTH_PROVIDER

  const resumed = await oauth.finishUpstream<{
    verifier: string
  }>(c.req.raw)

  const code = c.req.query("code")

  if (!code || c.req.query("error")) {
    return c.text("Google sign-in was cancelled.", 400)
  }

  const tokenResponse = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type":
          "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        code,
        client_id: c.env.GOOGLE_CLIENT_ID,
        client_secret: c.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: CALLBACK_URL,
        grant_type: "authorization_code",
        code_verifier: resumed.data.verifier,
      }),
    }
  )

  if (!tokenResponse.ok) {
    return c.text("Google authentication failed.", 401)
  }

  const token = await tokenResponse.json() as {
    access_token: string
  }

  const profileResponse = await fetch(
    "https://openidconnect.googleapis.com/v1/userinfo",
    {
      headers: {
        Authorization: `Bearer ${token.access_token}`,
      },
    }
  )

  if (!profileResponse.ok) {
    return c.text("Unable to verify Google account.", 401)
  }

  const profile = await profileResponse.json() as {
    sub: string
    email: string
    email_verified: boolean
  }

  if (
    !c.env.ALLOWED_EMAIL ||
    !profile.sub ||
    !profile.email ||
    profile.email_verified !== true ||
    profile.email.toLowerCase() !==
      c.env.ALLOWED_EMAIL.trim().toLowerCase()
  ) {
    return c.text("This account is not authorized.", 403)
  }

  const authorization =
    await oauth.completeAuthorization({
      request: resumed.request,
      userId: profile.sub,
      metadata: {},
      scope: resumed.request.scope,
      props: {
        email: profile.email.toLowerCase(),
        userId: profile.sub,
      },
    })

  resumed.headers.set(
    "Location",
    authorization.redirectTo
  )

  return new Response(null, {
    status: 302,
    headers: resumed.headers,
  })
})

const apiHandler = {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {

    const props = ctx.props as {
      email?: string
    } | undefined

    if (
      !env.ALLOWED_EMAIL ||
      !props?.email ||
      props.email !==
        env.ALLOWED_EMAIL.trim().toLowerCase()
    ) {
      return new Response("Forbidden", {
        status: 403,
      })
    }

    if (!env.ZEPP_EMAIL || !env.ZEPP_PASSWORD) {
      return new Response("Zepp not configured", {
        status: 503,
      })
    }

    const server = createServer(env)

    const transport =
      new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      })

    await server.connect(transport)

    return transport.handleRequest(request)
  },
}

export default new OAuthProvider<Env>({
  apiRoute: "/mcp",
  apiHandler,
  defaultHandler: app,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
  scopesSupported: ["mcp:read", "offline_access"],
  resourceMetadata: {
    resource: `${BASE_URL}/mcp`,
    authorization_servers: [BASE_URL],
  },
  accessTokenTTL: 3600,
  refreshTokenTTL: 2592000,
})
