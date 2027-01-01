// Loopback-only Interface example. The Main API bearer never reaches the page.
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {Readable} from "node:stream";

const {RAYSHOMAR_BOARD_TOKEN: token, CLI = "rayshomar-cli"} = process.env;
const [attempt, operator] = process.argv.slice(2);
if (!token || !/^[a-f0-9-]{36}$/.test(attempt) || !/^0x[a-fA-F0-9]{40}$/.test(operator)) {
    throw new Error("Set RAYSHOMAR_BOARD_TOKEN and pass the attempt UUID and operator address");
}
const host = "127.0.0.1:4780";
const api = "http://127.0.0.1:4591";
const pages = ["/index.html","/worker.mjs","/release.mjs","/page.mjs"];

createServer(async (req, res) => {
    const reject = code => res.writeHead(code).end();
    res.setHeader("Cross-Origin-Opener-Policy","same-origin");
    res.setHeader("Cross-Origin-Embedder-Policy","require-corp");
    res.setHeader("Cross-Origin-Resource-Policy","same-origin");
    res.setHeader("Cache-Control","no-store");
    res.setHeader("X-Frame-Options","DENY");
    if (req.headers.host !== host) return reject(403);
    const path = req.url === "/" ? "/index.html" : req.url;
    try {
        if (req.method === "GET" && pages.includes(path)) {
            res.setHeader("Content-Type", path.endsWith(".mjs") ? "text/javascript" : "text/html");
            return res.end(await readFile(new URL("." + path, import.meta.url)));
        }
        if (req.headers["sec-fetch-site"] !== "same-origin") return reject(403);
        let url, options;
        if (req.method === "GET" && /^\/v1\/wasm\/[a-zA-Z0-9._/-]+$/.test(path) &&
            !path.split("/").some(s => s === "." || s === "..")) {
            url = path;
            options = {headers:{authorization:"Bearer " + token}};
        } else if (req.method === "POST" && req.headers.origin === "http://" + host) {
            let body = "";
            req.setEncoding("utf8");
            for await (const part of req) {
                body += part;
                if (body.length > 98304) return reject(413);
            }
            if (path === "/inputs") {
                const {credential} = JSON.parse(body);
                if (!/^0x[0-9a-f]{128}$/.test(credential)) return reject(400);
                const {stdout} = await promisify(execFile)(CLI, ["browser-inputs","--attempt",attempt,
                    "--operator",operator,"--credential",credential], {maxBuffer: 16 << 20, timeout: 60000});
                res.setHeader("Content-Type","application/json");
                return res.end(stdout);
            }
            if (path === "/ballots") url = "/v1/attempts/" + attempt + "/ballots";
            else if (["/v1/registration","/v1/registration/context"].includes(path)) url = path;
            else return reject(404);
            options = {method:"POST", headers:{"content-type":"application/json"}, body};
        } else return reject(404);
        const response = await fetch(api + url, {...options, redirect:"error"});
        res.writeHead(response.status, {"content-type":response.headers.get("content-type") || "application/octet-stream"});
        Readable.fromWeb(response.body).on("error", () => res.destroy()).pipe(res);
    } catch {
        if (!res.headersSent) reject(502);
        else res.destroy();
    }
}).listen(4780, "127.0.0.1", () => console.log("Demo at http://" + host));
