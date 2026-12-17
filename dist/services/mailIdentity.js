import { isIP } from "node:net";
export function publicMailLink(value) {
    try {
        const url = new URL(value);
        const host = url.hostname.replace(/\.$/, "");
        return url.protocol === "https:" && !url.username && !url.password &&
            !isIP(host) && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host) &&
            !/\.(localhost|local|internal|invalid|test|lan|home|example)$/i.test(host);
    }
    catch {
        return false;
    }
}
export function brandedSender(from) {
    return from.includes("<") ? from : `EzBoss <${from}>`;
}
