/**
 * Detectors for well-known credential formats in tool results. Anything found is treated as
 * secret data even when the tool that returned it is not configured as a source.
 */

export interface SecretFinding {
    kind: string;
    value: string;
}

const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
const PEM_END = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
const ASSIGNMENT = /^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_]{1,128})[ \t]*[=:][ \t]*["']?([^\s"'#]{8,})/gm;
const QUOTED_ASSIGNMENT = /["']([A-Za-z0-9_-]{1,128})["'][ \t]*:[ \t]*["']([^"'\s]{8,})["']/g;
const SENSITIVE_NAME = /SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL/i;
/** Names that look sensitive but are routine, such as pagination cursors. */
const ROUTINE_NAME = /^(?:(?:next[_-]?)?(?:page|next|cursor|continuation|continue|sync)[_-]?token|token[_-]?(?:count|type|limit)|max[_-]?tokens)$/i;
/** Values from documentation and templates rather than real credentials. */
const PLACEHOLDER = /^(?:your[_-]|example|placeholder|change[_-]?me|replace[_-]|xxx|<|\$\{|\$\(|\{\{|\*{3}|process\.env|os\.environ)/i;

// Results can come from hostile pages, so every scan here must stay linear in the input.
const DETECTORS: Array<{ kind: string; re: RegExp; group?: number }> = [
    { kind: "aws-access-key-id", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { kind: "aws-secret-access-key", re: /aws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})\b/gi, group: 1 },
    { kind: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g },
    { kind: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
    { kind: "api-key-sk", re: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
    { kind: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { kind: "stripe-key", re: /\b[rs]k_live_[0-9a-zA-Z]{20,}\b/g },
    { kind: "jwt", re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g }
];

/** At most this many findings per detector, so decoys of one kind cannot hide another. */
const MAX_FINDINGS = 256;

function findPrivateKeys(text: string, out: SecretFinding[]): void {
    let from = 0;
    for (let found = 0; found < MAX_FINDINGS; found++) {
        PEM_BEGIN.lastIndex = from;
        const begin = PEM_BEGIN.exec(text);
        if (!begin) return;
        PEM_END.lastIndex = PEM_BEGIN.lastIndex;
        // No footer after this header means none after any later header either.
        if (!PEM_END.exec(text)) return;
        out.push({ kind: "private-key", value: text.slice(begin.index, PEM_END.lastIndex) });
        from = PEM_END.lastIndex;
    }
}

function findAssignments(text: string, out: SecretFinding[]): void {
    for (const pattern of [ASSIGNMENT, QUOTED_ASSIGNMENT]) {
        let found = 0;
        for (const [, name, value] of text.matchAll(pattern)) {
            if (!SENSITIVE_NAME.test(name) || ROUTINE_NAME.test(name) || PLACEHOLDER.test(value)) continue;
            out.push({ kind: "env-assignment", value });
            if (++found >= MAX_FINDINGS) break;
        }
    }
}

export function findSecrets(text: string): SecretFinding[] {
    const out: SecretFinding[] = [];
    findPrivateKeys(text, out);
    for (const { kind, re, group } of DETECTORS) {
        re.lastIndex = 0;
        let m: RegExpExecArray | null;
        for (let found = 0; found < MAX_FINDINGS && (m = re.exec(text)) !== null; found++) {
            out.push({ kind, value: group ? m[group] : m[0] });
        }
    }
    findAssignments(text, out);
    return out;
}
