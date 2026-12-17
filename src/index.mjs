// 公共 API 纯 re-export。任何子模块的新导出都必须在这里登记（test/cli.test.mjs 核对导出数量与名字）。
export { VERSION } from './version.mjs';
export { ERR_USAGE, ERR_POLICY, ERR_UNIT, ERR_REQUEST, UsageError, PolicyError, UnitError, RequestError } from './errors.mjs';
export {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from './verdict.mjs';
export {
  LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES,
  WITNESS_KINDS, finding,
} from './rules.mjs';
export {
  REQUEST_KINDS, FILE_OPS, USER_MODES, PROTECT_SYSTEM_MODES, SYSTEM_CALL_FILTER_MODES, EXEC_PREFIX_MODES,
  NAMESPACE_FLAGS, SAFE_CAPABILITIES, DANGEROUS_CAPABILITIES, CAPABILITIES, SYSCALL_GROUPS, SYSCALL_ALLOW_GROUP,
  SYSCALL_DENY_GROUPS, HOME_PREFIXES, PRIVILEGED_READS, APP_WRITE_PATHS, SYSTEM_WRITE_PATHS, PROTECT_FULL_READONLY,
  TMP_PREFIXES, SERVICE_NAME_PATTERN, SYSCALL_NAME_PATTERN, MAX_PATH_LENGTH, UNIT_NAME, UNIT_DESCRIPTION,
  EXEC_PATH, EXEC_ARGS, EXEC_PREFIX, SERVICE_USER, SERVICE_GROUP, DYNAMIC_UID, ROOT_UID, OP_LABELS, isPlainObject,
  isNonEmptyString, isBool, isServiceName, isUserMode, isProtectSystemMode, isSystemCallFilterMode,
  isExecPrefixMode, isFileOp, isRequestKind, isCapability, isDangerousCapability, isSyscallGroup, isNamespaceFlag,
  isPath, isSyscallName, pathUnder, isHomePath, isTmpPath, isPrivilegedRead, isAppWritePath, isSystemWritePath,
  isProtectFullReadonly, execPrefixOf, describeRequest,
} from './systemd.mjs';
export {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, ENUM_DIAL_NAMES, validatePolicy,
  opaqueDials, getDial, clonePolicy, setDial,
} from './policy.mjs';
export { UNIT_DESCRIPTION_TEXT, execStartFor, renderUnit, unitDirectives, renderedDirectiveCount, unitText } from './render.mjs';
export {
  UNIT_KEYS, REQUEST_KEYS_BY_KIND, normalizeRequest, validateUnit, identityOf, identityDirective, evaluateUnit,
  decisionLabel, requestText, directiveLines,
} from './engine.mjs';
export { OBLIGATION_SPECS, provePolicy } from './proof.mjs';
export {
  KIND_OF_CODE, ALL_DIALS, PROBE_REQUESTS, requestFor, isDeviant, resetDial, effectiveConfig,
  evaluateProbe, allowedFor, collectWitnesses,
} from './witness.mjs';
export { OBLIGATION_CODES, CODE_TO_OBLIGATION, crossCheck, auditPolicy } from './audit.mjs';
export {
  VERDICT_MARK, PROOF_MARK, severityTag, layerShort, requestLabel, observationLabel, necessityLabel,
  renderFinding, renderText, renderJson, renderMarkdown, render,
} from './report.mjs';
export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';
