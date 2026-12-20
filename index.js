//
// Proxy Backblaze S3 compatible API requests, with signed URL verification,
// Referer/Origin gating, and optional custom app-header enforcement
//
// Adapted from https://github.com/obezuk/worker-signed-s3-template
//
import { AwsClient } from 'aws4fetch'

const UNSIGNABLE_HEADERS = [
    // These headers appear in the request, but are never passed upstream
    'x-forwarded-proto',
    'x-real-ip',
    // We can't include accept-encoding in the signature because Cloudflare
    // sets the incoming accept-encoding header to "gzip, br", then modifies
    // the outgoing request to set accept-encoding to "gzip".
    // Not cool, Cloudflare!
    'accept-encoding',
    // Conditional headers are not consistently passed upstream
    'if-match',
    'if-modified-since',
    'if-none-match',
    'if-range',
    'if-unmodified-since',
    // App-level gate headers should never be forwarded or signed for B2
    'x-app-key',
];

const ALLOWED_ORIGINS = [
    "https://iskantv.com",
    "https://www.iskantv.com",
];

// URL needs colon suffix on protocol, and port as a string
const HTTPS_PROTOCOL = "https:";
const HTTPS_PORT = "443";

// How many times to retry a range request where the response is missing content-range
const RANGE_RETRY_ATTEMPTS = 3;

// Filter out cf-* and any other headers we don't want to include in the signature
function filterHeaders(headers, env) {
    // Suppress irrelevant IntelliJ warning
    // noinspection JSCheckFunctionSignatures
    return new Headers(Array.from(headers.entries())
        .filter(pair => !(
            UNSIGNABLE_HEADERS.includes(pair[0].toLowerCase())
            || pair[0].toLowerCase().startsWith('cf-')
            || ('ALLOWED_HEADERS' in env && !env['ALLOWED_HEADERS'].includes(pair[0].toLowerCase()))
        ))
    );
}

function createHeadResponse(response) {
    return new Response(null, {
        headers: response.headers,
        status: response.status,
        statusText: response.statusText
    });
}

function timingSafeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
        return false;
    }
    let mismatch = 0;
    for (let i = 0; i < a.length; i++) {
        mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return mismatch === 0;
}

function getCorsHeaders(request) {
    const origin = request.headers.get("Origin");
    const allowedOrigin = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
    return {
        "Access-Control-Allow-Origin": allowedOrigin,
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Range, X-App-Key",
        "Vary": "Origin, Referer",
    };
}

function isAllowedRefererOrOrigin(request) {
    const origin = request.headers.get("Origin");
    const referer = request.headers.get("Referer");

    const matchesAllowed = (value) => {
        if (!value) return false;
        try {
            const parsed = new URL(value);
            const normalized = `${parsed.protocol}//${parsed.host}`;
            return ALLOWED_ORIGINS.includes(normalized);
        } catch {
            return false;
        }
    };

    // Blocks direct browser pastes (empty Referer & Origin) and foreign sites
    return matchesAllowed(origin) || matchesAllowed(referer);
}

function authorizeRequest(request, env) {
    if (!isAllowedRefererOrOrigin(request)) {
        return new Response("Forbidden: invalid origin or referer", {
            status: 403,
            headers: getCorsHeaders(request),
        });
    }

    // Optional custom header check (only enable if your client sends X-App-Key)
    const requireAppKey = String(env.REQUIRE_APP_KEY || "false") === "true";
    if (requireAppKey) {
        const appKey = request.headers.get("X-App-Key") || "";
        if (!env.APP_STREAM_KEY || !timingSafeEqual(appKey, env.APP_STREAM_KEY)) {
            return new Response("Forbidden: invalid app key", {
                status: 403,
                headers: getCorsHeaders(request),
            });
        }
    }

    return null;
}

async function verifySignedUrl(request, secret) {
    if (!secret) return false;

    const url = new URL(request.url);
    const expires = url.searchParams.get("expires");
    const token = url.searchParams.get("token");

    if (!expires || !token) return false;

    const expiresNum = Number(expires);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(expiresNum) || now > expiresNum) return false;

    const message = `${url.pathname}:${expires}`;
    const key = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );
    const sig = await crypto.subtle.sign(
        "HMAC",
        key,
        new TextEncoder().encode(message)
    );
    const expected = btoa(String.fromCharCode(...new Uint8Array(sig)))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

    return timingSafeEqual(token, expected);
}

function isListBucketRequest(env, path) {
    const pathSegments = path.split('/');

    return (env['BUCKET_NAME'] === "$path" && pathSegments.length < 2) // https://endpoint/bucket-name/
        || (env['BUCKET_NAME'] !== "$path" && path.length === 0); // https://bucket-name.endpoint/ or https://endpoint/
}

function withCorsHeaders(response, request) {
    const headers = new Headers(response.headers);
    const cors = getCorsHeaders(request);
    for (const [key, value] of Object.entries(cors)) {
        headers.set(key, value);
    }
    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
    });
}

// Suppress IntelliJ's "unused default export" warning
// noinspection JSUnusedGlobalSymbols
export default {
    async fetch(request, env) {
        if (request.method === "OPTIONS") {
            return new Response(null, {
                status: 204,
                headers: getCorsHeaders(request),
            });
        }

        // Keep GET and HEAD so HTML5 <video> streaming and byte-range seeks work
        if (!['GET', 'HEAD'].includes(request.method)) {
            return new Response(null, {
                status: 405,
                statusText: "Method Not Allowed",
                headers: getCorsHeaders(request),
            });
        }

        // Ensure SIGNING_SECRET is configured before checking tokens
        if (!env.SIGNING_SECRET) {
            return new Response("Server signing secret not configured", {
                status: 500,
                headers: getCorsHeaders(request),
            });
        }

        // Enforce signed URL verification first
        const isValid = await verifySignedUrl(request, env.SIGNING_SECRET);
        if (!isValid) {
            return new Response("Link expired or unauthorized", {
                status: 403,
                headers: getCorsHeaders(request),
            });
        }

        // Enforce Referer/Origin and optional X-App-Key header
        const authError = authorizeRequest(request, env);
        if (authError) {
            return authError;
        }

        const url = new URL(request.url);

        // Incoming protocol and port is taken from the worker's environment.
        // Local dev mode uses plain http on 8787, and it's possible to deploy
        // a worker on plain http. B2 only supports https on 443
        url.protocol = HTTPS_PROTOCOL;
        url.port = HTTPS_PORT;

        // Remove leading slashes from path
        let path = url.pathname.replace(/^\//, '');
        // Remove trailing slashes
        path = path.replace(/\/$/, '');

        // Reject list bucket requests unless configuration allows it
        if (isListBucketRequest(env, path) && String(env['ALLOW_LIST_BUCKET']) !== "true") {
            return new Response(null, {
                status: 404,
                statusText: "Not Found",
                headers: getCorsHeaders(request),
            });
        }

        // Set RCLONE_DOWNLOAD to "true" to use rclone with --b2-download-url
        // See https://rclone.org/b2/#b2-download-url
        const rcloneDownload = String(env["RCLONE_DOWNLOAD"]) === 'true';

        // Set upstream target hostname.
        switch (env['BUCKET_NAME']) {
            case "$path":
                // Bucket name is initial segment of URL path
                url.hostname = env['B2_ENDPOINT'];
                break;
            case "$host":
                // Bucket name is initial subdomain of the incoming hostname
                url.hostname = url.hostname.split('.')[0] + '.' + env['B2_ENDPOINT'];
                break;
            default:
                // Bucket name is specified in the BUCKET_NAME variable
                url.hostname = env['BUCKET_NAME'] + "." + env['B2_ENDPOINT'];
                break;
        }

        // Certain headers, such as x-real-ip, appear in the incoming request but
        // are removed from the outgoing request. If they are in the outgoing
        // signed headers, B2 can't validate the signature.
        const headers = filterHeaders(request.headers, env);

        // Create an S3 API client that can sign the outgoing request
        const client = new AwsClient({
            "accessKeyId": env['B2_APPLICATION_KEY_ID'],
            "secretAccessKey": env['B2_APPLICATION_KEY'],
            "service": "s3",
        });

        // Save the request method, so we can process responses for HEAD requests appropriately
        const requestMethod = request.method;

        if (rcloneDownload) {
            if (env['BUCKET_NAME'] === "$path") {
                // Remove leading file/ prefix from the path
                url.pathname = path.replace(/^file\//, "");
            } else {
                // Remove leading file/{bucket_name}/ prefix from the path
                url.pathname = path.replace(/^file\/[^/]+\//, "");
            }
        }

        // Sign the outgoing request
        //
        // For HEAD requests Cloudflare appears to change the method on the outgoing request to GET (#18), which
        // breaks the signature, resulting in a 403. So, change all HEADs to GETs. This is not too inefficient,
        // since we won't read the body of the response if the original request was a HEAD.
        const signedRequest = await client.sign(url.toString(), {
            method: 'GET',
            headers: headers
        });

        // For large files, Cloudflare will return the entire file, rather than the requested range
        // So, if there is a range header in the request, check that the response contains the
        // content-range header. If not, abort the request and try again.
        // See https://community.cloudflare.com/t/cloudflare-worker-fetch-ignores-byte-request-range-on-initial-request/395047/4
        if (signedRequest.headers.has("range")) {
            let attempts = RANGE_RETRY_ATTEMPTS;
            let response;
            do {
                let controller = new AbortController();
                response = await fetch(signedRequest.url, {
                    method: signedRequest.method,
                    headers: signedRequest.headers,
                    signal: controller.signal,
                });
                if (response.headers.has("content-range")) {
                    // Only log if it didn't work first time
                    if (attempts < RANGE_RETRY_ATTEMPTS) {
                        console.log(`Retry for ${signedRequest.url} succeeded - response has content-range header`);
                    }
                    // Break out of loop and return the response
                    break;
                } else if (response.ok) {
                    attempts -= 1;
                    console.error(`Range header in request for ${signedRequest.url} but no content-range header in response. Will retry ${attempts} more times`);
                    // Do not abort on the last attempt, as we want to return the response
                    if (attempts > 0) {
                        controller.abort();
                    }
                } else {
                    // Response is not ok, so don't retry
                    break;
                }
            } while (attempts > 0);

            if (attempts <= 0) {
                console.error(`Tried range request for ${signedRequest.url} ${RANGE_RETRY_ATTEMPTS} times, but no content-range in response.`);
            }

            if (requestMethod === 'HEAD') {
                // Original request was HEAD, so return a new Response without a body
                return withCorsHeaders(createHeadResponse(response), request);
            }

            // Return whatever response we have rather than an error response
            // This response cannot be aborted, otherwise it will raise an exception
            return withCorsHeaders(response, request);
        }

        // Send the signed request to B2
        const fetchPromise = fetch(signedRequest);

        if (requestMethod === 'HEAD') {
            const response = await fetchPromise;
            return withCorsHeaders(createHeadResponse(response), request);
        }

        const response = await fetchPromise;
        return withCorsHeaders(response, request);
    },
};
