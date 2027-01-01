// What the operator's rules see of phox. Modelled on polkit.
(() => {
    "use strict";
    const YES = "yes", NO = "no";
    const rules = [], lines = [];
    const { parse, stringify } = JSON;

    globalThis.phox = Object.freeze({
        Result: Object.freeze({ YES, NO }),
        addRule(rule) {
            if (typeof rule !== "function") throw new TypeError("phox.addRule() takes a function");
            rules.push(rule);
        },
        log(...values) {
            lines.push(values.map((v) => (typeof v === "string" ? v : (stringify(v) ?? String(v)))).join(" "));
        },
    });

    // The first rule that has an opinion decides.
    const decide = (question) => {
        const [action, subject] = parse(question);
        for (const rule of rules) {
            const answer = rule(action, subject);
            if (answer === YES || answer === NO) return answer;
            if (answer !== undefined && answer !== null) {
                throw new TypeError(`a rule returned ${stringify(answer) ?? typeof answer}, which is neither phox.Result.YES nor NO`);
            }
        }
        return null;
    };

    // Returns JSON, whatever happens.
    return (question) => {
        let answer = null, error = null;
        try {
            if (question === null) answer = rules.length;
            else answer = decide(question);
        } catch (e) {
            error = e instanceof Error ? `${e}` : `a rule threw ${stringify(e) ?? typeof e}`;
        }
        return stringify({ answer, error, log: lines.splice(0) });
    };
})();
