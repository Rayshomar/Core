const get = id => document.getElementById(id);
const status = get("status"), submit = get("submit");
const saved = JSON.parse(sessionStorage.getItem("voter"));
get("registration").hidden = !!saved;
get("token").required = !saved;
get("ballot").hidden = !saved;
get("choice").required = !!saved;
if (saved) {
    submit.textContent = "Encrypt and submit";
    status.textContent = "Registered. Vote when your test election opens.";
}
function display(receipt) {
    get("result").hidden = false;
    get("receipt").value = JSON.stringify(receipt, null, 2);
    get("caption").textContent = receipt.entry_hash ? "Copy your receipt for lookup" : "Saved commitment · awaiting receipt";
}
if (sessionStorage.lookup) display(JSON.parse(sessionStorage.lookup));

get("form").onsubmit = event => {
    event.preventDefault();
    const worker = new Worker("/worker.mjs", {type:"module"});
    submit.disabled = true;
    status.textContent = "Checking the signed release…";
    function finish(message) {
        status.textContent = message;
        submit.disabled = false;
        worker.terminate();
    }
    worker.onerror = () => finish("Browser worker failed.");
    worker.onmessage = ({data}) => {
        try {
            if (data.error) return finish(data.error);
            if (data.stage) status.textContent = data.stage;
            if (data.saved) {
                sessionStorage.voter = JSON.stringify(data.saved);
                location.reload();
            }
            if (data.commitment || data.receipt) {
                const entry = data.receipt || data.commitment;
                sessionStorage.lookup = JSON.stringify(entry);
                display(entry);
                if (data.commitment) worker.postMessage("saved");
                else finish("Submitted. The entry hash identifies your signed no-chain receipt.");
            }
        } catch (error) { finish(String(error)); }
    };
    const pass = new TextEncoder().encode(get("pass").value);
    worker.postMessage({token:saved ? null : get("token").value, pass, saved,
        choice:Number(get("choice").value) - 1}, [pass.buffer]);
    get("form").reset();
};
