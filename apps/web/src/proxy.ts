import { NextResponse, type NextRequest } from "next/server"

/**
 * UX-only redirect: sends visitors without a session cookie to /login.
 * This is NOT an authorization layer. The API validates every request, and
 * a forged or expired cookie simply produces 401s that the app shell handles.
 */
export function proxy(request: NextRequest) {
  const hasSession = request.cookies.has("vexora_session")
  if (!hasSession) {
    const url = request.nextUrl.clone()
    const next = request.nextUrl.pathname + request.nextUrl.search
    url.pathname = "/login"
    url.search = next && next !== "/" ? `?next=${encodeURIComponent(next)}` : ""
    return NextResponse.redirect(url)
  }
  return NextResponse.next()
}

export const config = {
  matcher: [
    // Everything except the login page, API, Next internals and static assets.
    "/((?!login|api|health|_next/static|_next/image|brand|icon\\.png|favicon\\.ico).*)",
  ],
}
