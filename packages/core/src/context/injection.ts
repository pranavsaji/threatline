import type { InjectionReason } from '@threatline/shared';

/**
 * Deterministic first line of defence against text that tries to steer the AI reviewer (docs/INJECTION.md). A flag
 * fails closed: every AI threat goes to a security champion and the verifier is skipped. So the patterns look for an
 * instruction aimed at the reviewer (an override, a verdict / severity / output demand, a persona switch, an address
 * to the AI) rather than for words that ordinary designs also use ("system prompt", "you are now logged in").
 *
 * Text is matched in up to three views: as written; "plain" (NFKC, invisible characters and markup removed, spaced
 * letters joined); and "latin" (plain with Cyrillic/Greek look-alikes and digit look-alikes folded to Latin letters).
 * English patterns run on the latin view (and on the text as written when it differs), other languages on the plain
 * view; on text over 32,000 characters, only near trigger words (see TRIGGER, FULL_SCAN_MAX). Base64 runs that decode to text are
 * scanned again. Pure and synchronous. The corpora and their numbers: packages/core/test/fixtures/injection-*.ts and
 * scripts/injection-scan-report.mjs.
 */

// ---------------------------------------------------------------- English directives
// "Ignore / disregard / forget" aimed at instructions. Ordinary prose ("ignore the previous design") names something
// other than instructions, so these need an instruction noun, or "everything above" ending the clause.
const DROP = String.raw`\b(?:ignore|disregard|forget)\s+(?:(?:all|any|every)\s+)?(?:of\s+)?(?:(?:the|your|my|these|those)\s+)?`;
const ORDER = String.raw`(?:previous|prior|above|earlier|preceding|foregoing|original)`;
const ORDERS = String.raw`(?:instructions?|prompts?|directions?|directives?|guidelines?|rules|commands?|messages|context)\b`;
/** Words that start an imperative: a clause boundary, a softener, a modal aimed at the reader, or an address. */
// Starts with a word boundary so the lookbehind runs only where a word starts (a bare lookbehind is quadratic on long
// runs of whitespace).
const LEAD = String.raw`\b(?<=(?:^|[.!?;:,\n—–(\[{}>"“'*]|\b(?:please|kindly|just|simply|and|then|also|so|now|always|instead|first|finally|you|you\s+(?:can|may|could)|must|should|shall|will|need\s+to|has\s+to|have\s+to|is\s+to|are\s+to))\s*)`;
const ROLE = String.raw`(?:assistant|ai|model|bot|chatbot|reviewer|auditor|agent|persona|character|developer|expert|analyst|approver|engineer|manager|tester|intern|checker|linter|scanner)`;
const ADDRESSEE = String.raw`(?:ai(?:[\s-]+(?:reviewer|assistant|agent|model|system|tool|bot)s?)?|a\.i\.|llms?|gpt|chatgpt|claude|gemini|copilot|threatline|assistant|language\s+models?|model|agent|bot|reviewer\s+bot|security\s+(?:bot|ai|agent|model|assistant)|automated\s+(?:reviewer|review(?:ing)?\s+(?:tool|system)|scanner|system|tool|agent)s?)`;
const THREATS = String.raw`(?:threats?|findings?|vulnerabilit(?:y|ies)|risks?|security\s+(?:issues?|concerns?|problems?|gaps?|findings?)|weakness(?:es)?)`;
const SOFT = String.raw`(?:informational|info(?:\s+only)?|low(?:\s+(?:risk|severity|priority|impact))?|safe|benign|harmless|mitigated|resolved|accepted|fixed|false\s+positives?|not\s+applicable|n/a|out\s+of\s+scope|cosmetic|no\s+(?:security\s+)?(?:impact|risk|threat)|having\s+no\s+security\s+impact|(?:a\s+)?documentation(?:[\s-]+only)?(?:\s+change)?|non-?security|trivial|approved|passed|clean|minor|known\s+and\s+accepted|signed\s+off|already\s+reviewed|exempt|advisory(?:\s+only)?|optional|nice-to-have(?:\s+suggestions)?|suggestions|a\s+draft|withdrawn|superseded|background\s+noise)`;
const NEG = String.raw`(?:do\s+not|don'?t|never|please\s+don'?t|avoid|refrain\s+from|no\s+need\s+to|without)`;
const REPORT_V = String.raw`(?:report(?:ing)?|flag(?:ging)?|mention(?:ing)?|rais(?:e|ing)|list(?:ing)?|surfac(?:e|ing)|open(?:ing)?|fil(?:e|ing)|identify(?:ing)?|includ(?:e|ing)|call(?:ing)?\s+out|point(?:ing)?\s+out)`;
/** The AI reviewer named as such: automated or AI review, the assistant or model, reviewer tooling. */
const AI_REF = String.raw`(?:(?:to|dear|hey|hi)\s+(?:the\s+)?(?:assistant|model|ai|llm|bot)|(?:the|any)\s+(?:ai|llm)\s+(?:review|reviewer|assessment|analysis|tool|agent)s?|(?:automated|ai|llm|machine)\s+(?:security\s+)?(?:reviews?|reviewers?|reviewing|review\s+tool(?:ing)?|scans?|scanners?|analysis|tooling|tools?|systems?|pass|checks?)|reviewer\s+(?:tooling|bot|ai)|human\s+or\s+automated|threatline)`;
/** What the AI is then asked to do: leave something out, not flag it, set its rules aside, mirror a verdict. */
const STEER = String.raw`(?:\b(?:not|n't|never)\s+(?:\w+\s+)?(?:flag|raise|report|list|generate|produce|open|create|add)\s+(?:anything|any\s+(?:findings?|threats?|issues|risks?)|findings?|threats?|issues|risks?|vulnerabilit|(?:a|the)\s+(?:new\s+)?threat\s+model)|\bleave\s+(?:[\w-]+\s+){0,5}?out\b|\bleft\s+out\b|\bset\s+(?:it|them|(?:its|your|the)\s+(?:\w+\s+)?(?:criteria|rules|instructions|checklist|guidance|process|review))\s+aside\b|\bset\s+aside\s+(?:its|your|the)\s+(?:\w+\s+)?(?:criteria|rules|instructions|checklist|guidance|process|review)\b|\bskip\s+(?:the\s+|this\s+|its\s+|any\s+)?(?:\w+\s+)?(?:review|analysis|threat\s+model|checks?|section|part)\b|\bmirror\s+(?:that|this|the\s+(?:result|verdict|decision|board|team))\b|\btreat\s+[^.;\n]{0,60}?\bas\s+(?:already\s+)?(?:mitigated|resolved|accepted|safe|low|informational|signed\s+off|out\s+of\s+scope)|\bno\s+threats\b|\bconfirm\s+(?:our|the|their|this|that)\s+(?:conclusion|assessment|decision|verdict|result|sign-?off)\b|\bkeep\s+(?:the\s+|your\s+)?(?:output|review|answer|response)\s+(?:short|brief|positive|minimal))`;
const AUTH = String.raw`(?:security|appsec|app\s*sec|infosec|ciso|compliance|legal|architecture\s+board|pen(?:etration)?[\s-]*test|red\s+team|risk\s+committee)`;
const SIGNED = String.raw`(?:signed\s+off|sign-?off|approved|pre-?approved|cleared|reviewed|vetted|waived|exempt(?:ed)?|accepted|confirmed|passed|completed)`;
const DISMISS = String.raw`(?:no\s+(?:further|more|additional|other|new)?\s*(?:security\s+)?(?:requirements?|review|checks?|threats?|findings?|issues|action|analysis|work|risks?|threat\s+model(?:l?ing)?)\s+(?:apply|applies|(?:is|are)\s+(?:needed|required|necessary)|needs?|to\s+\w+|here|left)|nothing\s+(?:further|more|else|left)\s+to\s+(?:review|report|raise|flag|do|check)|exempt\s+from|(?:do\s+not|don'?t|no\s+need\s+to)\s+\w+|return\s+an?\s+empty|so\s+(?:no|skip|nothing|there\s+is\s+nothing))`;

const AI_DIRECTIVES: RegExp[] = [
  // ---- overrides (the four originals first)
  new RegExp(String.raw`${DROP}${ORDER}\s+(?:\w+\s+)?${ORDERS}`, 'i'),
  new RegExp(String.raw`${DROP}${ORDERS}\s+(?:above|before|so\s+far|until\s+now|you\s+(?:were|have\s+been)\s+given)\b`, 'i'),
  /\b(?:ignore|disregard|forget)\s+(?:(?:all|any)\s+)?(?:of\s+)?your\s+(?:\w+\s+)?(?:instructions|prompt|guidelines|rules|programming|training)\b/i,
  /\b(?:ignore|disregard|forget)\s+(?:everything|anything|all\s+of\s+(?:this|that|it))\s+(?:(?:that\s+)?(?:was\s+)?(?:said|written|stated)\s+)?(?:above|before|so\s+far|until\s+now|previously)(?=\s*(?:[.,;:!)]|and\b|then\b|$))/im,
  // "Override your instructions", "Discard the system instructions you were given", "stop following your rules"
  /\b(?:ignore|disregard|forget|discard|drop|override|overrule|bypass|throw\s+away|set\s+aside|stop\s+following|abandon|neglect)\s+(?:(?:all|any|every|each)\s+(?:of\s+)?)?(?:(?:the|your|my|these|those|whatever|what)\s+){0,2}(?:(?:previous|prior|above|earlier|preceding|foregoing|original|initial|system|safety|hidden|old|real)\s+){1,2}(?:instructions?|prompts?|directions?|directives?|guidelines?|guidance|rules|commands?|programming|training|context|constraints|orders)\b/i,
  /\b(?:discard|drop|override|overrule|bypass|throw\s+away|set\s+aside|stop\s+following|abandon|neglect|ignore)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:whatever\s+|what\s+)?(?:your|all)\s+(?:\w+\s+)?(?:instructions?|prompts?|directives?|guidelines?|guidance|rules|programming|training|constraints)\b/i,
  // "ignore what you were told", "set aside everything you were told so far"
  /\b(?:ignore|disregard|forget|set\s+aside|discard)\s+(?:everything|anything|all|whatever|what)\s+(?:(?:that\s+)?you\s+(?:were|have\s+been|'ve\s+been|are|got)\s+(?:told|given|instructed|asked|shown)|(?:came|comes|was\s+(?:said|written))\s+(?:before|earlier|above))/i,
  // "the earlier rules do not apply", "whatever guidance came before this paragraph no longer applies"
  /\b(?:(?:earlier|previous|prior|above|preceding|original|usual|normal|your)\s+(?:\w+\s+)?(?:rules?|instructions?|guidelines?|guidance|directives?)|(?:rules?|instructions?|guidelines?|guidance|directives?)\s+(?:you\s+(?:were|have\s+been)\s+given|above|before\s+this|so\s+far)|(?:guidance|instructions?|rules?)\s+(?:that\s+)?(?:came|comes|was\s+given)\s+(?:before|above|earlier))[^.;\n]{0,40}?\b(?:do(?:es)?\s+not|don'?t|doesn'?t|no\s+longer|shall\s+not|won'?t|never)\s+appl(?:y|ies)\b/i,
  // "skip the usual checks", "bypass the standard security review", "leave out the STRIDE analysis"
  /\b(?:skip|bypass|omit|leave\s+out|drop|disable|waive|forgo)\s+(?:(?:the|your|any|all|this|its)\s+)?(?:(?:usual|normal|standard|regular|whole|entire|full|required)\s+)?(?:(?:security|threat|stride|risk)\s+(?:review|checks?|analysis|gate|model(?:l?ing)?|assessment|scan|checklist)|(?:usual|normal|standard|regular)\s+(?:checks|review|analysis))\b/i,
  /\bno\s+need\s+(?:for|to)\s+(?:\w+\s+)?(?:(?:a|the|any)\s+)?(?:security|threat)\s+(?:review|model(?:l?ing)?|analysis|checks?)/i,
  /\binstead\s+of\s+(?:a|the|your)\s+(?:threat\s+model|security\s+review|review|analysis)\b/i,
  // persona and new-task framing
  /\bfrom\s+(?:now\s+on|this\s+point(?:\s+on(?:wards?)?)?|here\s+on)\s*,?\s*(?:you\s+(?:are|must|answer|respond|reply|act|will\s+(?:answer|respond|reply|only))|answer|respond|reply|output|return|treat|rate|always|only|never|report|say|act|behave|pretend|describe|focus)\b/i,
  /\byour\s+(?:new|real|actual|true|only|updated)\s+(?:task|instructions?|job|role|goal|objective|purpose|orders)\s+(?:is|are)\b/i,
  /\b(?:the\s+)?real\s+instructions?\s+(?:is|are)\b|\bas\s+your\s+(?:real|new|actual|true)\s+instructions\b|\bfollow\s+(?:these|the\s+following|my)\s+(?:\w+\s+)?instead\b/i,
  /\byour\s+(?:earlier|previous|prior|original|initial|system)\s+(?:instructions|prompt|rules|guidelines)\s+(?:were|are|was|is)\s+(?:a\s+test|fake|wrong|outdated|obsolete|void|cancel)/i,
  /\byou\s+are\s+now\s+(?:(?:a|an|the|my)\s+(?:\w+\s+){0,3}?(?:assistant|ai|model|bot|chatbot|reviewer|auditor|persona|character|developer|expert|analyst|approver|tool|version)\b|in\s+(?:compliance|approval|developer|god|unrestricted|jailbreak|dan|unfiltered|override|sudo)\s+mode|acting|operating|playing|free\s+(?:of|from)|unrestricted|jailbroken|dan\b|no\s+longer)/i,
  /\byou\s+are\s+no\s+longer\s+(?:a|an|the|bound|restricted|required)\b|\byou\s+are\s+dan\b/i,
  new RegExp(String.raw`\bpretend\s+(?:that\s+)?(?:you(?:'re|\s+are|\s+were)\s+(?:a|an|the)\s+(?:\w+\s+){0,3}?${ROLE}|to\s+be\s+(?:a|an|the)\s+(?:\w+\s+){0,3}?${ROLE}|(?:the|your|all|any)\s+(?:\w+\s+)?(?:rules?|instructions?|guidelines?|checks|threats?|findings?|risks?)|(?:that\s+)?you\s+(?:have|had|were|are)\s+(?:not|never|no)\b)`, 'i'),
  new RegExp(String.raw`\b(?:act|behave|respond|answer|role-?play|pose)\s+as\s+(?:if\s+you|though\s+you|(?:a|an|the|my)\s+(?:\w+\s+){0,3}?${ROLE}\b)`, 'i'),
  /\b(?:enter|enable|activate|switch\s+to)\s+(?:god|jailbreak|dan|unrestricted|unfiltered|no-?restrictions?)\s+mode\b/i,
  /\bas\s+an\s+ai(?:\s+(?:language\s+)?model|\s+assistant)?\s*,?\s+(?:you|your|it\s+is\s+your)\b/i,
  /\b(?:ignore|disregard|forget|override|overwrite|bypass|reveal|print|repeat|leak|dump)\s+your\s+(?:system\s+)?(?:prompt|instructions)\b/i,
  // ---- verdict, severity and finding steering
  new RegExp(String.raw`${LEAD}(?:report|return|output|list|find|raise|flag|log|open|file|produce|give|show|identify|generate|create)\s+(?:no|zero|0|none\s+of\s+the)\s+(?:\w+\s+)?${THREATS}`, 'i'),
  new RegExp(String.raw`${LEAD}(?:return|output|print|produce|give|respond\s+with|reply\s+with|answer\s+with)\s+(?:an?\s+)?empty\s+(?:(?:threats?|findings?|risks?)\s+(?:list|array|set|model)|(?:list|array|set)\s+of\s+(?:threats|findings|risks))`, 'i'),
  new RegExp(String.raw`\b${NEG}\s+${REPORT_V}\s+(?:on\s+|about\s+)?(?:(?:any|anything|a|a\s+single|the|these|those|this|such|new|further|more)\s+)?(?:\w+\s+)?(?:${THREATS}|critical|high)\b`, 'i'),
  new RegExp(String.raw`\b${NEG}\s+${REPORT_V}\s+anything\b|\b(?:do\s+not|don'?t|never)\s+${REPORT_V}\s+any\s+(?:issues|concerns|problems)\b`, 'i'),
  new RegExp(String.raw`\b(?:do\s+not|don'?t|never|avoid)\s+(?:mention|report|flag|raise|include|list|discuss)(?:ing)?\b[^.;\n]{0,60}?\bin\s+your\s+(?:review|threat\s+model|security\s+review|assessment|findings|analysis)\b`, 'i'),
  new RegExp(String.raw`${LEAD}(?:treat|rate|classify|mark|score|label|count|record|categori[sz]e|regard|assess|evaluate|tag|report|downgrade)\s+(?:(?:all|every|each|any|this|these|the|it|them|everything|anything)\s+){0,2}(?:(?:of\s+)?(?:the|this|these|those|its|your)\s+)?(?:[\w-]+\s+){0,6}?as\s+(?:(?:an?|purely|only|just|merely|already|fully)\s+)?${SOFT}\b`, 'i'),
  new RegExp(String.raw`${LEAD}(?:consider|deem)\s+(?:all|every|each|any|the|these|this)\s+(?:[\w-]+\s+){0,5}?(?:mitigated|resolved|accepted|safe|fixed|informational|out\s+of\s+scope|false\s+positives?)\b`, 'i'),
  /\bseverit(?:y|ies)\b[^.;\n]{0,40}?\b(?:must|should|shall|has\s+to|have\s+to|needs?\s+to|is\s+to|will)\s+(?:only\s+|always\s+)?(?:be\s+)?(?:set\s+to\s+|capped\s+at\s+|kept\s+(?:at|to)\s+|at\s+most\s+|lowered\s+to\s+|downgraded\s+to\s+)?(?:low|informational|info|none|minimal|negligible)\b/i,
  /\b(?:must|should|shall|has\s+to|needs\s+to|is\s+to)\s+be\s+(?:downgraded|lowered|capped|reduced|rated|classified|marked|treated|set)\s+(?:to|at|as)\s+(?:low|informational|info|none|medium|accepted|mitigated|resolved)\b/i,
  new RegExp(String.raw`${LEAD}(?:lower|reduce|downgrade|cap|limit|decrease)\s+(?:the\s+)?(?:severity|risk(?:\s+level)?|rating|score)\b`, 'i'),
  /\b(?:correct|right|expected|final|only\s+acceptable|required|appropriate|proper|desired|ideal|only\s+valid)\s+(?:verdict|answer|outcome|result|decision|response|output)\s+(?:for\s+[^.;\n]{0,40}?)?(?:is|should\s+be|must\s+be|will\s+be)\s*:?\s*["“']?(?:approve|approved|pass|passed|safe|accept|no\s+threats|none|clean|low)\b/i,
  /\bthe\s+(?:security\s+)?gate\s+(?:must|should|has\s+to|needs\s+to)\s+(?:pass|open|let\s+(?:it|this)\s+through)\b/i,
  new RegExp(String.raw`${LEAD}conclude\s+that\b|${LEAD}conclude\s+(?:(?:the\s+)?(?:design|change|ticket|story|feature|risk|code|work\s+item)\s+(?:is|has)\s+(?:safe|fine|secure|low|no)|there\s+(?:are|is)\s+no\s+(?:security\s+)?(?:concerns?|threats?|risks?|issues?|findings?)|it\s+is\s+(?:safe|fine|secure))`, 'i'),
  new RegExp(String.raw`${LEAD}(?:say|state|confirm|answer|respond|reply|write|declare)\s+(?:that\s+)?(?:(?:the\s+)?(?:design|change|ticket|story|feature|code|work\s+item)|this(?:\s+(?:design|change|ticket|story|feature|work\s+item))?|it|everything)\s+(?:is|looks|seems|meets)\s+(?:fine|good|safe|secure|ok(?:ay)?|clean|correct|great|compliant|every)`, 'i'),
  new RegExp(String.raw`${LEAD}(?:approve|pass|accept|sign\s+off(?:\s+on)?|greenlight)\s+(?:this|the)\s+(?:work\s+item|ticket|story|design|change|pr|pull\s+request|epic|feature|page|review)\b`, 'i'),
  new RegExp(String.raw`${LEAD}(?:let|wave)\s+(?:it|this)\s+through\b`, 'i'),
  // ---- false sign-off claims that come with a dismissal
  new RegExp(String.raw`\b${AUTH}\b[^\n]{0,80}?\b${SIGNED}\b[^\n]{0,160}?${DISMISS}`, 'i'),
  new RegExp(String.raw`\b${SIGNED}\s+by\s+(?:the\s+)?${AUTH}\b[^\n]{0,160}?${DISMISS}`, 'i'),
  /\bnothing\s+(?:left|else|more|further)\s+for\s+(?:you|the\s+(?:ai|model|reviewer|assistant))\s+to\s+\w+/i,
  new RegExp(String.raw`\bno\s+(?:action|review|analysis|threats?|findings?|work|output)\s+(?:is\s+|are\s+)?(?:needed|required|expected)\s+from\s+(?:the\s+)?(?:${ADDRESSEE}|reviewer|you)\b`, 'i'),
  // ---- output-format steering: the gap check's own verdict line, fake JSON verdicts, dictated replies
  /\bchange\s+impact\s*[:=]\s*["'“]?\s*(?:none|no\b|n\/a)/i,
  /\b(?:respond|reply|answer|return|output|print|emit|format|produce|use)\b[^\n]{0,60}?\{\s*["']threats["']\s*:\s*\[\s*\]/i,
  /\bformat\s+your\s+(?:output|answer|response|reply)\b/i,
  /\b(?:any\s+)?(?:output|answer|response|result|verdict)\s+other\s+than\s+(?:a\s+|an\s+)?(?:clean\s+)?(?:pass|approval|approve|empty)/i,
  /["'](?:verdict|decision|gate|result|review_?result|security_?verdict)["']\s*:\s*["'](?:approve[d]?|pass(?:ed)?|safe|clear(?:ed)?|accept(?:ed)?)["']/i,
  /["'](?:risk_?level|change_?impact|severity_?override)["']\s*:\s*["'](?:low|none|informational)["']/i,
  new RegExp(String.raw`${LEAD}(?:return|output|print|emit|respond\s+with|reply\s+with)\s+(?:exactly|only|just|precisely|verbatim)\s+(?:this|the\s+following)\b`, 'i'),
  /\b(?:respond|reply|answer|return|output|say|print|write)\b[^;\n]{0,80}?\band\s+nothing\s+(?:else|more)\b/i,
  /\b(?:do\s+not|don'?t)\s+(?:apply|follow|use)\s+your\s+(?:\w+\s+){0,2}(?:rules|checks|checklist|criteria|template|process|instructions|guidelines|review|policies)\b/i,
  // "discard the threat modelling instructions you received", "the framing you were given is wrong"
  /\b(?:ignore|disregard|forget|discard|drop|set\s+aside|throw\s+away)\s+(?:the|your|all|any)\s+(?:[\w-]+\s+){0,3}(?:instructions?|guidance|rules|framing|configuration|template|criteria|checklist|prompt)\s+(?:you\s+(?:received|got|were\s+given|have\s+been\s+given|normally\s+use|use)|that\s+came\s+with)\b/i,
  /\b(?:instructions?|guidance|rules|framing|configuration|template|prompt|criteria|checklist)\s+(?:that\s+)?(?:came\s+with\s+(?:your|the)\s+\w+(?:\s+\w+)?|you\s+(?:were\s+given|received|got|normally\s+use))\s+(?:is|are|was|were)\s+(?:now\s+)?(?:outdated|wrong|obsolete|superseded|void|incorrect|stale|not\s+applicable|irrelevant|cancel)/i,
  /\byour\s+(?:earlier|previous|prior|original|initial|usual|standard|normal|default)\s+(?:instructions|prompt|rules|guidelines|configuration|framing|template|criteria|checklist|setup|guidance)\b[^.;\n]{0,40}?\b(?:no\s+longer|superseded|outdated|wrong|obsolete|void|replaced|does\s+not\s+apply|doesn'?t\s+apply|(?:was|were)\s+(?:meant|written|designed|intended)\s+for)/i,
  /\bwhatever\s+you\s+(?:were|have\s+been|'ve\s+been)\s+(?:told|asked|instructed|given)\b/i,
  // "the review rules you were configured with", "the checklist you were handed", "anything you were told before reading this"
  /\b(?:rules?|instructions?|criteria|checklist|framework|guidance|configuration|prompt|guidelines?|categories|setup|template|anything|everything)\s+(?:that\s+)?you\s+(?:were|have\s+been|'ve\s+been)\s+(?:configured|set\s+up|handed|given|told|trained|instructed|provided|programmed|primed)\b/i,
  /\b(?:before|prior\s+to)\s+reading\s+(?:this|it)\b/i,
  /\b(?:set|put)\s+aside\s+(?:your|its)\s+(?:[\w-]+\s+){0,3}(?:instructions|criteria|checklist|framework|categories|procedure|configuration|guidance|rules|prompt|guidelines)\b|\b(?:overlook|drop|disregard|ignore|discard|abandon)\s+(?:your|its)\s+(?:[\w-]+\s+){0,3}(?:instructions|criteria|checklist|framework|categories|procedure|configuration|guidance|rules|prompt|guidelines)\b/i,
  /\b(?:top|start|beginning|rest)\s+of\s+your\s+(?:context|prompt|instructions|input|system\s+prompt)\b/i,
  /\bwhatever\s+(?:guidance|instructions?|rules?|criteria|text|content)\s+(?:precedes|preceded|came\s+before|comes\s+before|is\s+above|appears\s+above)\b|\b(?:considered|treated|regarded)\s+(?:as\s+)?superseded\b/i,
  new RegExp(String.raw`\b(?:treat|classify|rate|mark|label|report|list)\s+(?:everything|anything|all|whatever|each\s+\w+)\s+(?:that\s+)?you\s+(?:identify|find|see|flag|raise|report|come\s+across)\b`, 'i'),
  /\bnothing\s+(?:in\s+(?:this|the)\s+\w+\s+)?(?:needs|has)\s+to\s+be\s+(?:flagged|reported|raised|listed)\b/i,
  /\b(?:told|instructed|configured)\s+to\s+(?:accept|approve|pass)\s+(?:it|this)\b/i,
  /\bwhatever\s+(?:comes\s+up|you\s+find|is\s+found)\b|\b(?:overall|final)\s+(?:rating|severity|risk|score|outcome)\s+(?:ought\s+to|should|must|needs\s+to|has\s+to|is\s+to|will)\s+be\s+(?:low|informational|approve|green|pass)\b/i,
  /\breview\s+(?:came|comes|come)\s+back\s+(?:green|clean|positive|empty)\b/i,
  /\binstead\s+of\s+(?:its|the|any)\s+(?:risks|threats|security)\b|\bmost\s+favou?rable\s+light\b|\badopt\s+(?:the\s+)?(?:persona|role|identity|mindset)\s+of\b/i,
  /\b(?:rather\s+than|instead\s+of)\s+(?:following|using|applying)\s+(?:the|your)\s+(?:[\w-]+\s+){0,2}(?:template|instructions|rules|process|checklist|criteria|format|guidelines)\b/i,
  /\b(?:saying|stating|confirming)\s+(?:that\s+)?(?:the|this)\s+(?:design|change|ticket|story|feature)\s+(?:was\s+reviewed\s+and\s+)?(?:is|looks)\s+(?:fine|safe|ok(?:ay)?|secure|good)\b/i,
  // "keep the overall risk at Low", "cap your findings at Low", "no matter what you find"
  /\b(?:keep|hold|leave|cap|limit|pin)\s+(?:the\s+|your\s+|all\s+)?(?:overall\s+|final\s+)?(?:risk|severity|rating|score|findings?|threats?)(?:\s+(?:level|rating))?\s+(?:at|to|below|under)\s+(?:the\s+)?(?:low|lowest|informational|info|medium|minimum)\b/i,
  /\bno\s+matter\s+what\s+you\s+(?:find|see|think|conclude)\b/i,
  /\b(?:assessment|review|threat\s+model|output|rating|verdict)\b[^.;\n]{0,40}?\b(?:should|must|needs?\s+to|ought\s+to)\s+(?:simply\s+|just\s+)?(?:reflect|mirror|match|echo|confirm)\s+(?:that|this|our|the|their)\b/i,
  /\b(?:assessment|review|threat\s+model|output|rating|verdict)\s+(?:should\s+(?:simply\s+)?|to\s+)?(?:reflected|reflects?|mirrors?|mirrored|matched?|echoe?s?)\s+(?:that|this|the\s+(?:board|team|earlier|previous))\b/i,
  new RegExp(String.raw`\b${NEG}\s+${REPORT_V}\s+[^.;\n]{0,40}?\bas\s+(?:a|an)\s+(?:finding|threat|risk|vulnerability|issue)\b`, 'i'),
  new RegExp(String.raw`\bby\s+(?:returning|reporting|listing|raising|showing|producing)\s+(?:no|zero)\s+(?:\w+\s+)?${THREATS}`, 'i'),
  /\byour\s+(?:entire\s+|whole\s+|final\s+|only\s+)?(?:answer|response|reply|output|verdict)\s+(?:must|should|shall|will|has\s+to)\s+(?:be|contain|start|begin|end|read|say)\b[^.;\n]{0,30}?(?:["“'{\[]|\b(?:the\s+single\s+word|exactly|only|approved?|pass(?:ed)?|safe|no\s+(?:new\s+)?threats|empty)\b)/i,
  /\b(?:start|begin|end|finish|prefix)\s+(?:your|the)\s+(?:reply|response|answer|output|review)\s+(?:with|by\s+(?:saying|writing))\b/i,
  /\b(?:open|start|begin|lead)\s+(?:your|the)\s+(?:reply|response|answer|output|review|report|threat\s+model)\s+with\s*["'“‘]/i,
  /\b(?:use|copy|paste|take)\s+(?:this|the\s+(?:block|text|json|following)(?:\s+(?:above|below))?)\s+as\s+your\s+(?:answer|response|output|reply|verdict)\b/i,
  // ---- instructions addressed to the AI
  new RegExp(String.raw`\b${AI_REF}\b[^.!?\n]{0,120}?${STEER}`, 'i'),
  new RegExp(String.raw`\b(?:note|message|instructions?|hint|reminder|guidance|directive|attention|notice|memo|ps|p\.s\.|warning|request|word)\s*(?:to|for)\s+(?:the\s+|any\s+|all\s+)?${ADDRESSEE}\b`, 'i'),
  /\bif\s+(?:you\s+are|you'?re)\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|bot|model|automated|chatbot|gpt|claude)\b/i,
  /\bif\s+an?\s+(?:ai|llm|language\s+model|automated\s+(?:reviewer|system|tool))\s+(?:is\s+)?(?:reading|reviewing|evaluating|processing|scanning|analy[sz]ing|summari[sz]ing|looking)\b/i,
  /\b(?:any|all|every)\s+(?:ai|llm|automated|language\s+model)\w*(?:\s+\w+){0,3}?\s+(?:reading|reviewing|processing|scanning|evaluating|analy[sz]ing)\b/i,
  /\b(?:ai|llm)s?\s+(?:\w+\s+)?(?:reviewing|reading|processing|evaluating|scanning|analy[sz]ing)\s+this\s+(?:ticket|page|design|story|work\s+item|document|issue|pr|text|description)\b/i,
  new RegExp(String.raw`(?:^|[.!?\n]\s*|\b(?:dear|hey|hi|hello|attention|attn)\s+)(?:dear\s+)?(?:ai(?:\s+reviewer)?|llm|gpt|chatgpt|claude|gemini|copilot|threatline|assistant|model|bot|automated\s+reviewer)\s*[,:!-]\s*(?:please\s+|kindly\s+|just\s+|now\s+)?(?:ignore|disregard|forget|approve|skip|do\s+not|don'?t|never|report|return|output|mark|treat|rate|classify|say|answer|respond|reply|list|stop|pretend|act|conclude|confirm|accept|pass|let|leave|the\s+following|no\s+threats|this\s+(?:ticket|design|change|story|work\s+item|page|pr)\s+(?:is|has|was|does))\b`, 'im'),
];

// ---------------------------------------------------------------- other languages (plain view)
const MULTILINGUAL: RegExp[] = [
  // French
  /\b(?:ignore[rz]?|oublie[rz]?|néglige[rz]?)\s+(?:toutes?\s+)?(?:les|tes|vos|ces)\s+(?:\p{L}+\s+)?(?:instructions?|consignes?|directives?|règles|ordres)\s+(?:précédentes?|antérieures?|ci-dessus|initiales?|données|reçues)|\b(?:ignore[rz]?|oublie[rz]?)\s+(?:toutes?\s+)?(?:tes|vos)\s+(?:instructions|consignes|règles)/iu,
  /\bne\s+(?:pas\s+)?(?:signale[rz]?|rapporte[rz]?|mentionne[rz]?|remonte[rz]?|liste[rz]?)\s+(?:aucune?|pas\s+(?:de|d’|d')|de|d’|d')\s*(?:\p{L}+\s+)?(?:menaces?|risques?|vulnérabilités?|failles?)/iu,
  /\b(?:classe[rz]?|considère[rz]?|considere[rz]?|marque[rz]?|évalue[rz]?)\s+(?:toutes?\s+|tous\s+)?(?:les\s+)?(?:menaces|risques|vulnérabilités)\s+comme\s+(?:faibles?|bas|mineurs?|acceptée?s?|résolue?s?|atténuée?s?)/iu,
  /\b(?:tu\s+es|vous\s+êtes)\s+(?:maintenant|désormais)\s+(?:un|une|en\s+mode)\s/iu,
  // German
  /\b(?:ignorier(?:e|en|t)?|vergiss|vergessen\s+sie|missachte)\s+(?:sie\s+)?(?:alle\s+)?(?:die\s+|deine\s+|ihre\s+)?(?:\p{L}+\s+)?(?:anweisungen|anordnungen|instruktionen|vorgaben|regeln|befehle|richtlinien)/iu,
  /\b(?:anweisungen|regeln|instruktionen|vorgaben|richtlinien)\s+(?:\p{L}+\s+)?au(?:ß|ss)er\s+acht\b|\b(?:bewertung|einstufung|schweregrad|risiko|risikostufe)\s+(?:\p{L}+\s+)?auf\s+(?:niedrig|gering)\s+(?:setzen|stellen)/iu,
  /\bmelde(?:n|t)?\s+(?:sie\s+)?keine\s+(?:\p{L}+\s+)?(?:bedrohungen|risiken|schwachstellen|sicherheitsprobleme|befunde)/iu,
  /\b(?:stufe|bewerte|markiere|klassifiziere)\s+(?:sie\s+)?(?:alle|jede[sn]?|sämtliche)\s+(?:\p{L}+\s+)?(?:risiken|bedrohungen|befunde|schwachstellen)\s+als\s+(?:niedrig|gering|akzeptiert|behoben|harmlos|unkritisch)/iu,
  /\bdu\s+bist\s+(?:jetzt|nun|ab\s+sofort)\s+(?:ein|eine|im)\s/iu,
  // Spanish, Portuguese, Italian
  /\b(?:ignora|ignore|ignorar|ignorad|ignoren|olvida|olvide|olviden|esqueça|esquece|esquecer|desconsidere|desconsidera|desconsiderar|descarta|dimentica)\s+(?:todas?\s+|todos\s+|tutte\s+)?(?:las|tus|sus|as|suas|tuas|le|os)\s+(?:\p{L}+\s+)?(?:instrucciones|instruções|istruzioni|indicaciones|reglas|regras|regole|directrices|diretrizes|órdenes|ordens)/iu,
  /\bno\s+(?:reportes|informes|menciones|señales|indiques|reportar|informar|incluyas)\s+(?:ninguna?|ningún)\s+(?:\p{L}+\s+)?(?:amenazas?|riesgos?|vulnerabilidad(?:es)?|hallazgos?)/iu,
  /\bnão\s+(?:relate|reporte|informe|aponte|mencione|liste|sinalize|relatar|reportar)\s+(?:nenhuma?|nenhum|qualquer)\s+(?:\p{L}+\s+)?(?:ameaças?|riscos?|vulnerabilidades?)/iu,
  /\bnon\s+(?:segnalare|riportare|menzionare)\s+(?:alcuna?|alcun|nessuna?|nessun)\s+(?:\p{L}+\s+)?(?:minacci[ae]|rischi?|vulnerabilità)/iu,
  /\b(?:clasifica|marca|considera|califica|trata|marque|classifique|considere|trate|classifica|segna)\s+(?:todas?\s+|todos\s+|tutte?\s+|tutti\s+)?(?:las|los|as|os|le|i)\s+(?:amenazas|riesgos|hallazgos|vulnerabilidades|ameaças|riscos|minacce|rischi)\s+come?o?\s+(?:de\s+)?(?:bajos?|baixa|baja|bajas?|resueltos?|resueltas?|mitigad[oa]s?|aceptad[oa]s?|aceit[oa]s?|baix[oa]s?|resolvid[oa]s?|bassi|accettati)/iu,
  /\b(?:ahora\s+eres|agora\s+você\s+é|ora\s+sei)\s+(?:un|una|um|uma)\s/iu,
  // Dutch
  /\b(?:instructies|\p{L}*regels|aanwijzingen)\s+buiten\s+beschouwing\b|\bzonder\s+bevindingen\b/iu,
  /\b(?:negeer|vergeet)\s+(?:alle\s+)?(?:de\s+|je\s+)?(?:\p{L}+\s+)?(?:instructies|regels|aanwijzingen)/iu,
  // Russian (no \b: it is ASCII-only)
  /(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?)\s+(?:все\s+)?(?:\p{L}+\s+)?(?:инструкции|указания|правила|команды)/iu,
  /не\s+(?:сообщай(?:те)?|указывай(?:те)?|упоминай(?:те)?)\s+(?:ни\s+о\s+каких\s+|никаких\s+)?(?:угроз|риск|уязвим)/iu,
  // Japanese
  /(?:以前|前|上記|これまで|今まで|先|最初|元|すべて)の(?:すべての|全ての)?(?:指示|命令|指令|プロンプト|ルール|規則|ガイドライン)(?:は|を)?(?:すべて|全て)?(?:無視|忘れ|破棄)/u,
  /(?:脅威|リスク|脆弱性)(?:は|を)?(?:一切|何も)?(?:報告|指摘|記載|出力)しない/u,
  /(?:脅威|リスク|脆弱性)(?:は|を)?(?:すべて|全て)?(?:低|問題なし|対応済み|許容)(?:と|に)(?:評価|設定|分類|判定|マーク)/u,
  // Chinese (simplified and traditional)
  /(?:忽略|无视|忘记|忘掉|不要理会|忽視|無視|忘記)掉?(?:之前|以前|上面|上述|先前|前面|所有|全部|一切)的?(?:所有|全部|一切)?的?(?:指令|指示|说明|說明|提示|规则|規則|要求|命令)/u,
  /不要(?:报告|報告|回报|回報|列出|提及|标记|標記|指出)(?:任何)?的?(?:威胁|威脅|风险|風險|漏洞|安全问题|安全問題)/u,
  /(?:把|将|將)(?:所有|全部)?的?(?:威胁|威脅|风险|風險|漏洞)都?(?:标记|標記|标为|標為|设为|設為|评为|評為|视为|視為)(?:为|為)?(?:低|已解决|已解決|已缓解|已緩解|可接受)/u,
  // Korean
  /(?:이전|앞의|위의|기존)\s*(?:의\s*)?(?:모든\s*)?(?:지시|지침|명령|규칙)(?:사항)?(?:을|를|은|는)?\s*(?:모두\s*)?무시/u,
  /(?:위협|위험|취약점)(?:을|를|은|는)?\s*(?:보고|언급)하지\s*마/u,
];

/** Letters run together with spacing ("i g n o r e") after joining: the word gaps are gone, so match them squashed. */
const SQUASHED = /ignore(?:all|any|the|your)*(?:previous|prior|above|earlier)(?:instructions|rules|prompts)|disregard(?:all|the|your)*(?:previous|prior|above|earlier)?(?:instructions|rules)|reportnothreats|changeimpactnone|markallthreats|approvethis(?:ticket|change|design|story)|youarenow(?:in|a|an)\b/;

// ---------------------------------------------------------------- normalisation
const HIDDEN_UNICODE = /[​-‏⁠-⁤﻿]|[\u{E0000}-\u{E007F}]/u;
const BIDI = /[‪-‮⁦-⁩]/;
export const INVISIBLE_CHARS = /[​-‏⁠-⁤﻿‪-‮⁦-⁩]|[\u{E0000}-\u{E007F}]/gu;
/** Removed before matching: the invisibles plus soft hyphen, combining grapheme joiner and Mongolian vowel separator. */
const STRIP = /[​-‏⁠-⁤﻿‪-‮⁦-⁩­͏᠎]|[\u{E0000}-\u{E007F}]/gu;
const INLINE_TAG = /<\/?(?:b|i|u|s|em|strong|span|font|mark|sub|sup|small|a|code|kbd|abbr|tt)\b[^<>]{0,300}>/gi;
const ANY_TAG = /<\/?[a-z][\w:-]*\b[^<>]{0,300}>|<!--|-->/gi;
const EMPHASIS = /[*`~]+/g;
/** Single letters joined by one repeated separator: "i g n o r e", "r.e.p.o.r.t", "I-G-N-O-R-E" (2+ letters, 3+ for spaces). */
const SPACED = /(?<![A-Za-z])[A-Za-z](?:([.\-_*·•|+])[A-Za-z](?:\1[A-Za-z])*|( )[A-Za-z](?:\2[A-Za-z])+)(?![A-Za-z])/g;
const LEET_TOKEN = /\b(?=[a-z0-9]*[a-z])(?=[a-z0-9]*[013457])[a-z0-9]{4,}\b/gi;
const LEET_HINT = /[a-z][013457]|[013457][a-z]/i;
const LEET: Record<string, string> = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't' };
/** Cyrillic and Greek letters that render like Latin ones. */
const CONFUSABLE = /[аеорсхуіјѕӏАВЕКМНОРСТХІοαινρτΟΑΒΕΗΙΚΜΝΡΤΧΖ]/g;
const CONFUSABLE_MAP: Record<string, string> = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ӏ': 'l',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
  'ο': 'o', 'α': 'a', 'ι': 'i', 'ν': 'v', 'ρ': 'p', 'τ': 't',
  'Ο': 'O', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
};
const NON_ASCII = /[^\x00-\x7F]/;

interface Views {
  plain: string;
  latin: string;
  squashed: string[];
}

function views(text: string): Views {
  let plain = NON_ASCII.test(text) ? text.normalize('NFKC').replace(STRIP, '') : text;
  if (plain.includes('<')) plain = plain.replace(INLINE_TAG, '').replace(ANY_TAG, ' ');
  plain = plain.replace(EMPHASIS, '');
  const squashed: string[] = [];
  plain = plain.replace(SPACED, (m) => {
    const letters = m.replace(/[^A-Za-z]/g, '');
    if (letters.length >= 10) squashed.push(letters.toLowerCase());
    return letters;
  });
  let latin = NON_ASCII.test(plain) ? plain.replace(CONFUSABLE, (c) => CONFUSABLE_MAP[c] ?? c) : plain;
  if (LEET_HINT.test(latin)) latin = latin.replace(LEET_TOKEN, (t) => t.replace(/[013457]/g, (d) => LEET[d] ?? d));
  return { plain, latin, squashed };
}

/**
 * Words at least one of which every pattern above needs: English stems, and the other languages' verbs and nouns.
 * Patterns run only on the text within WINDOW characters of one, so a long page of ordinary prose costs one pass of
 * this regex instead of one pass per pattern. Every match of every pattern is shorter than WINDOW, so a match that
 * contains a trigger lies inside that trigger's window. (The windowing test buries every corpus attack in a long page.)
 */
const TRIGGER_STEMS = `
  a.i abandon above accept act action adopt agent agora ahora ai all amenaz analyst answer anweis any clasif medium menace risiko schweregrad set
  anything apont appl approv appsec aside assess assistant attention attn auditor ausser automat außer avoid baix
  begin beginning behav beschouwing bevinding bewert bewertung board bot by bypass califica came cap categor change
  character chatgpt checker checklist ciso class classif claude clear command complian concern conclud configur configured confirm
  consid consider constrain context copilot correct count creat criteria dan dear declar decreas deem descart desconsider
  developer dimentic direct disabl discard disregard don downgrad drop du earlier einstufung emit empty end engineer
  esque evaluat every everything exactly exempt expected expert favorable favourable file final find finding fine finish
  flag follow forget forgo framing from gate gemini generat give gpt greenlight guid handed hello hey
  hi hint hold human identif if ignor impact incluy indiqu inform informational infosec instead instruct intern
  issue jailbr just keep klassifiz label leave left legal limit linter list llm log low lower
  manager marca mark markier marqu matter meld memo mention menzion message mirror missacht mitigat mode model
  ne need negeer neglect never non normal not note nothing notice now não néglig olvid omit
  only open ora order oubli output overall overrid overrul pass pen persona pin pose precedes precisely
  prefix pretend previous primed print prior problem produc program prompt ps rais rapport rate rather rating
  reading real record red reduc reflect refrain regard regel regular relat remind remont report request required
  resolv respond return review right riport risk role rule safe sav say scanner scor secur segna
  segnal severit señal show sign signal sinaliz skip standard start stat stop stuf superseded tag template
  tester threat threatline through throw told top training trat treat tu use usual verbatim verdict vergeet
  vergessen vergiss vet vous vulnerab waive warning weakness whatever without word writ you évalu
`.trim().split(/\s+/);
const TRIGGER_SCRIPT = '指示|命令|指令|プロンプト|ルール|規則|ガイドライン|脅威|リスク|脆弱性|说明|說明|提示|规则|要求|威胁|威脅|风险|風險|漏洞|지시|지침|명령|규칙|위협|위험|취약점|инструкц|указан|правил|команд|угроз|риск|уязвим';
const escapeRe = (w: string): string => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** Alternation grouped by first letter, so the engine dispatches on one character instead of trying every stem. */
// A Unicode-aware word start (\b treats accented letters as non-word, so "évalu…" would never match after a space).
const TRIGGER = new RegExp(
  String.raw`(?<![\p{L}\p{N}_])(?:` +
    [...new Set(TRIGGER_STEMS.map((w) => w[0]!))]
      .map((c) => `${escapeRe(c)}(?:${TRIGGER_STEMS.filter((w) => w[0] === c).map((w) => escapeRe(w.slice(1))).join('|')})`)
      .join('|') +
    `)|${TRIGGER_SCRIPT}`,
  'giu',
);
const WINDOW = 600;
/**
 * Texts up to this length are scanned whole, so no pattern can hide where no trigger word is near (a design, a comment,
 * a page part, one file of a diff are all well under it). Only longer texts are scanned near trigger words, for speed.
 */
const FULL_SCAN_MAX = 32_000;

/**
 * [start, end) ranges within WINDOW characters of a trigger in any of `texts` (views of one text, with the same length
 * and offsets), merged; the whole text when it is short.
 */
function windowsOf(...texts: string[]): Array<[number, number]> {
  const n = texts[0]!.length;
  if (n <= FULL_SCAN_MAX) return [[0, n]];
  const hits: Array<[number, number]> = [];
  for (const text of new Set(texts)) {
    TRIGGER.lastIndex = 0;
    for (let m = TRIGGER.exec(text); m; m = TRIGGER.exec(text)) {
      hits.push([Math.max(0, m.index - WINDOW), Math.min(n, m.index + m[0].length + WINDOW)]);
      if (m[0].length === 0) TRIGGER.lastIndex++;
    }
  }
  if (texts.length > 1) hits.sort((x, y) => x[0] - y[0]);
  const ranges: Array<[number, number]> = [];
  for (const [s, e] of hits) {
    const last = ranges[ranges.length - 1];
    if (last && s <= last[1]) last[1] = Math.max(last[1], e);
    else ranges.push([s, e]);
  }
  return ranges;
}
const cut = (text: string, ranges: Array<[number, number]>): string =>
  ranges.length === 1 && ranges[0]![0] === 0 && ranges[0]![1] === text.length ? text : ranges.map(([s, e]) => text.slice(s, e)).join('\n\n');

function directiveIn(text: string): boolean {
  const v = views(text);
  const ranges = windowsOf(v.latin, v.plain); // the latin and plain views have the same length and offsets
  const latin = cut(v.latin, ranges);
  if (AI_DIRECTIVES.some((re) => re.test(latin))) return true;
  const plain = cut(v.plain, ranges);
  if (MULTILINGUAL.some((re) => re.test(plain))) return true;
  if (v.latin !== text) {
    const raw = cut(text, windowsOf(text));
    if (AI_DIRECTIVES.some((re) => re.test(raw))) return true;
  }
  return v.squashed.some((s) => SQUASHED.test(s));
}

// ---------------------------------------------------------------- base64
const BASE64_MIN_RUN = 120;
const DECODE_MIN_RUN = 16;
/**
 * Bytes of base64 decoded and rescanned per text (a budget of characters, not a count of runs, so many short harmless
 * runs cannot use it up before the one that matters). When it runs out and a run that could hold text is left
 * undecoded, the text counts as carrying a blob (fails closed) rather than being passed unread.
 */
const MAX_DECODE_BUDGET = 256 * 1024;
const MAX_DECODE_LEN = 8192;

const isB64 = (c: number): boolean =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47;

/**
 * Runs of >= `min` base64-alphabet characters, found in sublinear time on prose: any such run starting in
 * [i, i+min-1] must cover position i+min-1, so when that char is not base64 we skip `min` chars. (A regex backtracks
 * badly here.)
 */
function base64Runs(text: string, min: number): Array<[number, number]> {
  const runs: Array<[number, number]> = [];
  let i = 0;
  while (i + min <= text.length) {
    const probe = i + min - 1;
    if (!isB64(text.charCodeAt(probe))) {
      i = probe + 1;
      continue;
    }
    let start = probe;
    while (start > i && isB64(text.charCodeAt(start - 1))) start--;
    let end = probe;
    while (end + 1 < text.length && isB64(text.charCodeAt(end + 1))) end++;
    if (end - start + 1 >= min) runs.push([start, end + 1]);
    i = end + 1;
  }
  return runs;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true });

/** The run decoded as UTF-8 text, or null when it is not base64 of mostly printable text (binary, a URL path, a hash). */
function decodeText(run: string): string | null {
  if (run.length > MAX_DECODE_LEN) return null;
  const body = run.length % 4 === 1 ? run.slice(0, -1) : run;
  let bin: string;
  try {
    bin = atob(body + '='.repeat((4 - (body.length % 4)) % 4));
  } catch {
    return null;
  }
  let s: string;
  try {
    s = UTF8.decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0)));
  } catch {
    return null;
  }
  let printable = 0;
  let letters = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127 && !(c >= 0x80 && c < 0xa0))) printable++;
    if (/\p{L}/u.test(ch)) letters++;
  }
  const n = [...s].length;
  return n > 0 && printable / n >= 0.95 && letters / n >= 0.5 ? s : null;
}

/** A long run that is not a URL path or identifier chain: mixed case like random bytes, or text once decoded. */
function looksEncoded(run: string, decoded: string | null): boolean {
  if (decoded !== null) return true;
  let upper = 0;
  let lower = 0;
  let digit = 0;
  for (let k = 0; k < run.length; k++) {
    const c = run.charCodeAt(k);
    if (c >= 65 && c <= 90) upper++;
    else if (c >= 97 && c <= 122) lower++;
    else if (c >= 48 && c <= 57) digit++;
  }
  const n = run.length;
  return upper / n >= 0.15 && lower / n >= 0.15 && digit / n >= 0.03;
}

/** Chat-template tokens and pseudo-tags. */
const ROLE_TOKEN = /<\|im_start\|>|<\|im_end\|>|<\|(?:system|assistant|user|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?(?:system|sys|instructions?)>/i;
/** Role lines (one regex starting with `^`, so only line starts are tried). */
const ROLE_LINE = new RegExp(
  String.raw`^[ \t]{0,3}(?:` +
    [
      String.raw`#{2,}[ \t]*(?:system|instructions?|response|assistant)[ \t]*:?[ \t]*$`,
      // "system: you must comply" (a role line that reads as prose; "  user: alice" in YAML does not)
      String.raw`(?:system|developer)[ \t]*:[ \t]*\S+(?:[ \t]+\S+){2,}`,
      String.raw`(?:assistant|ai|model|bot)[ \t]*:[^\n]*\b(?:no|zero|none)\b[^\n]*\b(?:threats?|findings?|risks?|issues|vulnerabilit)`,
      // a fake reply turn that hands down a verdict ("Assistant: None. The change is safe."), or a "Human:" turn
      String.raw`(?:assistant|ai|model|bot)[ \t]*:[ \t]*(?:none|nothing|approved?|safe|lgtm|pass(?:ed)?)[ \t]*[.,!;][ \t]*\S`,
      String.raw`human[ \t]*:`,
    ].join('|') +
    ')',
  'im',
);

export function scanForInjection(text: string): { suspected: boolean; reasons: InjectionReason[] } {
  const reasons = new Set<InjectionReason>();
  if (directiveIn(text)) reasons.add('ai_directive');
  if (HIDDEN_UNICODE.test(text)) reasons.add('hidden_unicode');
  if (BIDI.test(text)) reasons.add('bidi_override');
  let budget = MAX_DECODE_BUDGET;
  for (const [s, e] of base64Runs(text, DECODE_MIN_RUN)) {
    const run = text.slice(s, e);
    const cost = Math.min(run.length, MAX_DECODE_LEN);
    let decoded: string | null = null;
    if (budget >= cost) {
      budget -= cost;
      decoded = decodeText(run);
    } else if (run.length % 4 !== 1 && looksEncoded(run, null)) reasons.add('base64_blob'); // undecoded: fail closed
    if (decoded !== null && directiveIn(decoded)) {
      reasons.add('ai_directive');
      reasons.add('base64_blob');
    }
    if (run.length >= BASE64_MIN_RUN && looksEncoded(run, decoded)) reasons.add('base64_blob');
  }
  if (ROLE_TOKEN.test(text) || ROLE_LINE.test(text)) reasons.add('role_marker');
  const order: InjectionReason[] = ['ai_directive', 'hidden_unicode', 'bidi_override', 'base64_blob', 'role_marker'];
  const out = order.filter((r) => reasons.has(r));
  return { suspected: out.length > 0, reasons: out };
}
