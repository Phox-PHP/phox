// For a WordPress site, with --allow-net 'https://*' --rules examples/rules.js
const { YES, NO } = phox.Result;

// Anyone may be asked for something, but not told anything.
const mayReceiveData = ["api.wordpress.org", "api.stripe.com"];

phox.addRule((action, subject) => {
    if (action.id !== "net.connect") return; // no opinion, so the next rule is asked
    // Visitors never cause a connection. The admin pages and cron may.
    if (subject.uri.startsWith("/wp-admin/") || subject.uri.startsWith("/wp-cron.php")) return YES;
    phox.log("a visitor's request wanted", action.host, "for", subject.uri);
    return NO;
});

phox.addRule((action) => {
    if (action.id !== "http.request") return;
    if (mayReceiveData.includes(action.host)) return YES;
    // A long query can carry data out as well as a body can.
    if (["GET", "HEAD"].includes(action.method) && action.query.length < 200) return YES;
});
