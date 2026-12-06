package opaprocessor

import (
	"sort"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// CombinationCondition is one ingredient of a combined risk. A condition is
// considered present for a resource when at least one of its source controls
// (or source rules) is still failing after exceptions have been applied.
type CombinationCondition string

const (
	CombinationConditionPrivileged      CombinationCondition = "privileged"
	CombinationConditionHostMount       CombinationCondition = "hostMount"
	CombinationConditionSharedNamespace CombinationCondition = "sharedNamespace"
)

// Short aliases for callers that prefer to name the condition rather than the
// combination.
const (
	ConditionPrivileged      = CombinationConditionPrivileged
	ConditionHostMount       = CombinationConditionHostMount
	ConditionSharedNamespace = CombinationConditionSharedNamespace

	ConditionPrivilegedContainer = CombinationConditionPrivileged
	ConditionHostPath            = CombinationConditionHostMount
	ConditionHostNamespace       = CombinationConditionSharedNamespace

	CombinationConditionPrivilegedContainer = CombinationConditionPrivileged
	CombinationConditionHostPath            = CombinationConditionHostMount
	CombinationConditionHostNamespace       = CombinationConditionSharedNamespace
)

// CombinationControlID is the synthetic control that reports the built-in
// container-escape combination. It does not exist in the regolibrary; it is
// derived from already-evaluated controls after the scan.
const CombinationControlID = "C-0303"

// CombinationRuleName is the rule name attached to the built-in combination
// control.
const CombinationRuleName = "privileged-host-mount-shared-namespace"

// CombinationConditionSource maps one condition to the control items (and,
// optionally, specific rule names) that can establish it. ControlIDs and
// RuleNames are alternatives, not requirements: a hit from either is enough.
type CombinationConditionSource struct {
	Condition  CombinationCondition `json:"condition"`
	ControlIDs []string             `json:"controlIDs,omitempty"`
	RuleNames  []string             `json:"ruleNames,omitempty"`
}

// CombinationRule requires every listed condition on the same resource before
// it produces a finding. Multiple source hits for the same condition are
// deliberately collapsed: one condition is present or absent, never counted
// twice.
type CombinationRule struct {
	ID          string                 `json:"id"`
	ControlID   string                 `json:"controlID"`
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Remediation string                 `json:"remediation,omitempty"`
	Conditions  []CombinationCondition `json:"conditions"`
	BaseScore   float32                `json:"baseScore,omitempty"`
}

// CombinationHit is one source control's contribution to a condition. Hits are
// unique per control, condition and resource.
type CombinationHit struct {
	ControlID  string               `json:"controlID"`
	Condition  CombinationCondition `json:"condition"`
	ResourceID string               `json:"resourceID"`
	RuleNames  []string             `json:"ruleNames,omitempty"`
}

// CombinationHitTable is the required control -> combination condition -> hit
// table. It is the audit trail used by the post-scan decision.
type CombinationHitTable map[string]map[CombinationCondition][]CombinationHit

// ControlCombinationHitTable is an alias for callers that name the row shape
// (control item -> combination condition -> hit) explicitly.
type ControlCombinationHitTable = CombinationHitTable

// ControlConditionHit is a row-oriented view of CombinationHitTable.
type ControlConditionHit struct {
	ControlID string               `json:"controlID"`
	Condition CombinationCondition `json:"condition"`
	Hits      []CombinationHit     `json:"hits"`
}

// CombinationFinding is one resource that satisfies a combination rule.
type CombinationFinding struct {
	RuleID     string                 `json:"ruleID"`
	ControlID  string                 `json:"controlID"`
	ResourceID string                 `json:"resourceID"`
	Conditions []CombinationCondition `json:"conditions"`
	Evidence   []CombinationHit       `json:"evidence"`
	// Exempted is true when an exception disabled the synthetic combination
	// control after the combination was found. The source-condition trail stays
	// available in Evidence for audit output.
	Exempted bool `json:"exempted,omitempty"`
}

// CombinationEvaluation is the complete post-scan result: every source hit,
// every raw combination finding, and the findings that survived exceptions.
type CombinationEvaluation struct {
	Rules          []CombinationRule    `json:"rules"`
	Hits           CombinationHitTable  `json:"hits"`
	Findings       []CombinationFinding `json:"findings"`
	ActiveFindings []CombinationFinding `json:"activeFindings,omitempty"`
}

// Table returns the control -> condition -> hit table. It is equivalent to the
// Hits field and exists so callers can use the structural name directly.
func (e CombinationEvaluation) Table() CombinationHitTable {
	return e.Hits
}

// HitsFor returns the hits recorded for one control and condition.
func (t CombinationHitTable) HitsFor(controlID string, condition CombinationCondition) []CombinationHit {
	return t[controlID][condition]
}

// Rows flattens the table in deterministic control/condition order.
func (t CombinationHitTable) Rows() []ControlConditionHit {
	rows := make([]ControlConditionHit, 0, len(t))
	for controlID, byCondition := range t {
		for condition, hits := range byCondition {
			rows = append(rows, ControlConditionHit{
				ControlID: controlID,
				Condition: condition,
				Hits:      append([]CombinationHit(nil), hits...),
			})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].ControlID != rows[j].ControlID {
			return rows[i].ControlID < rows[j].ControlID
		}
		return rows[i].Condition < rows[j].Condition
	})
	return rows
}

// DefaultCombinationRules returns the built-in container-escape combination.
// The returned value is a copy so callers can customize it without changing
// package state.
func DefaultCombinationRules() []CombinationRule {
	return []CombinationRule{{
		ID:          CombinationRuleName,
		ControlID:   CombinationControlID,
		Name:        "Container escape combination risk",
		Description: "A workload combines a privileged container, a hostPath mount, and a shared host namespace. Each finding is lower impact on its own, but together they give a compromised container the filesystem and namespace access needed to escape to the node.",
		Remediation: "Remove the privileged flag, replace hostPath volumes with scoped volumes or CSI storage, and disable hostPID, hostIPC and hostNetwork unless the workload is an explicit node-level agent with a documented exception.",
		Conditions: []CombinationCondition{
			CombinationConditionPrivileged,
			CombinationConditionHostMount,
			CombinationConditionSharedNamespace,
		},
		BaseScore: 10,
	}}
}

// DefaultCombinationConditionSources maps the built-in conditions to the
// existing Kubescape controls that detect them. Both the current and the newer
// Pod Security Standards control IDs are accepted so an older scan set and a
// control-set migration produce the same combination decision.
func DefaultCombinationConditionSources() []CombinationConditionSource {
	return []CombinationConditionSource{
		{
			Condition: CombinationConditionPrivileged,
			ControlIDs: []string{
				"C-0057", // Privileged container
				"C-0193", // Privileged containers (PSS)
			},
		},
		{
			Condition: CombinationConditionHostMount,
			ControlIDs: []string{
				"C-0048", // HostPath mount
				"C-0045", // Writable hostPath mount
				"C-0203", // hostPath volume (PSS)
			},
		},
		{
			Condition: CombinationConditionSharedNamespace,
			ControlIDs: []string{
				"C-0038", // Host PID/IPC privileges
				"C-0041", // HostNetwork access
				"C-0194", // Host PID (PSS)
				"C-0195", // Host IPC (PSS)
				"C-0275", // Host PID, extended control
				"C-0276", // Host IPC, extended control
			},
		},
	}
}

// EvaluateCombinations evaluates the built-in rules and condition sources.
func EvaluateCombinations(resourcesResult map[string]resourcesresults.Result) CombinationEvaluation {
	return EvaluateCombinationRules(
		resourcesResult,
		DefaultCombinationRules(),
		DefaultCombinationConditionSources(),
	)
}

// EvaluateCombinationRisks is an alias for EvaluateCombinationRules.
func EvaluateCombinationRisks(
	resourcesResult map[string]resourcesresults.Result,
	rules []CombinationRule,
	sources []CombinationConditionSource,
) CombinationEvaluation {
	return EvaluateCombinationRules(resourcesResult, rules, sources)
}

// EvaluateCombinationRules is the pure post-scan combination decision. It does
// not read or write OPAProcessor state and its cost is linear in the number of
// (resource, control) pairs plus the number of combination rules. Conditions
// for the same resource are collapsed before rules are tested, so repeated
// findings from several controls for one condition cannot duplicate a hit.
func EvaluateCombinationRules(
	resourcesResult map[string]resourcesresults.Result,
	rules []CombinationRule,
	sources []CombinationConditionSource,
) CombinationEvaluation {
	if rules == nil {
		rules = DefaultCombinationRules()
	}
	if sources == nil {
		sources = DefaultCombinationConditionSources()
	}
	evaluation := CombinationEvaluation{
		Rules: cloneCombinationRules(rules),
		Hits:  make(CombinationHitTable),
	}

	conditionsByControl := make(map[string][]CombinationCondition)
	conditionsByRule := make(map[string][]CombinationCondition)
	for _, source := range sources {
		for _, controlID := range source.ControlIDs {
			conditionsByControl[controlID] = appendUniqueCondition(conditionsByControl[controlID], source.Condition)
		}
		for _, ruleName := range source.RuleNames {
			conditionsByRule[ruleName] = appendUniqueCondition(conditionsByRule[ruleName], source.Condition)
		}
	}

	rulesByCondition := make(map[CombinationCondition][]int)
	for i := range rules {
		for _, condition := range rules[i].Conditions {
			rulesByCondition[condition] = append(rulesByCondition[condition], i)
		}
	}

	// The map is iterated in sorted resource order so findings are deterministic
	// even though ResourcesResult itself is a map.
	resourceIDs := make([]string, 0, len(resourcesResult))
	for resourceID := range resourcesResult {
		resourceIDs = append(resourceIDs, resourceID)
	}
	sort.Strings(resourceIDs)

	seenHits := make(map[combinationHitKey]struct{})
	for _, mapResourceID := range resourceIDs {
		result := resourcesResult[mapResourceID]
		resourceID := result.ResourceID
		if resourceID == "" {
			resourceID = mapResourceID
		}

		present := make(map[CombinationCondition]struct{}, len(conditionsByControl))
		evidence := make(map[CombinationCondition][]CombinationHit, len(conditionsByControl))
		for controlIndex := range result.AssociatedControls {
			control := &result.AssociatedControls[controlIndex]
			if !control.GetStatus(nil).IsFailed() {
				continue
			}

			for _, condition := range conditionsByControl[control.ControlID] {
				recordConditionHit(&evaluation.Hits, seenHits, present, evidence, control.ControlID, condition, resourceID, failedRuleNames(control))
			}
			for ruleIndex := range control.ResourceAssociatedRules {
				rule := &control.ResourceAssociatedRules[ruleIndex]
				if !rule.GetStatus(nil).IsFailed() {
					continue
				}
				for _, condition := range conditionsByRule[rule.Name] {
					recordConditionHit(&evaluation.Hits, seenHits, present, evidence, control.ControlID, condition, resourceID, []string{rule.Name})
				}
			}
		}

		if len(present) == 0 {
			continue
		}

		candidates := make(map[int]struct{})
		for condition := range present {
			for _, ruleIndex := range rulesByCondition[condition] {
				candidates[ruleIndex] = struct{}{}
			}
		}
		for ruleIndex := range candidates {
			rule := rules[ruleIndex]
			if !allConditionsPresent(rule.Conditions, present) {
				continue
			}
			finding := CombinationFinding{
				RuleID:     rule.ID,
				ControlID:  combinationRuleControlID(rule),
				ResourceID: resourceID,
				Conditions: append([]CombinationCondition(nil), rule.Conditions...),
			}
			for _, condition := range rule.Conditions {
				finding.Evidence = append(finding.Evidence, evidence[condition]...)
			}
			evaluation.Findings = append(evaluation.Findings, finding)
		}
	}

	sort.SliceStable(evaluation.Findings, func(i, j int) bool {
		if evaluation.Findings[i].ResourceID != evaluation.Findings[j].ResourceID {
			return evaluation.Findings[i].ResourceID < evaluation.Findings[j].ResourceID
		}
		return evaluation.Findings[i].RuleID < evaluation.Findings[j].RuleID
	})
	evaluation.ActiveFindings = append(evaluation.ActiveFindings, evaluation.Findings...)
	return evaluation
}

// BuildCombinationHitTable builds only the control -> condition -> hit table,
// without evaluating combination findings. It is useful for audit output and
// for tests that need to inspect source evidence independently of a rule.
func BuildCombinationHitTable(
	resourcesResult map[string]resourcesresults.Result,
	sources []CombinationConditionSource,
) CombinationHitTable {
	return EvaluateCombinationRules(resourcesResult, []CombinationRule{}, sources).Hits
}

type combinationHitKey struct {
	controlID  string
	condition  CombinationCondition
	resourceID string
}

func recordConditionHit(
	table *CombinationHitTable,
	seen map[combinationHitKey]struct{},
	present map[CombinationCondition]struct{},
	evidence map[CombinationCondition][]CombinationHit,
	controlID string,
	condition CombinationCondition,
	resourceID string,
	ruleNames []string,
) {
	present[condition] = struct{}{}
	key := combinationHitKey{controlID: controlID, condition: condition, resourceID: resourceID}
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}

	hit := CombinationHit{
		ControlID:  controlID,
		Condition:  condition,
		ResourceID: resourceID,
		RuleNames:  append([]string(nil), ruleNames...),
	}
	byCondition := (*table)[controlID]
	if byCondition == nil {
		byCondition = make(map[CombinationCondition][]CombinationHit)
		(*table)[controlID] = byCondition
	}
	byCondition[condition] = append(byCondition[condition], hit)
	evidence[condition] = append(evidence[condition], hit)
}

func failedRuleNames(control *resourcesresults.ResourceAssociatedControl) []string {
	names := make([]string, 0, len(control.ResourceAssociatedRules))
	for i := range control.ResourceAssociatedRules {
		rule := &control.ResourceAssociatedRules[i]
		if rule.GetStatus(nil).IsFailed() {
			names = append(names, rule.Name)
		}
	}
	sort.Strings(names)
	return names
}

func allConditionsPresent(required []CombinationCondition, present map[CombinationCondition]struct{}) bool {
	for _, condition := range required {
		if _, ok := present[condition]; !ok {
			return false
		}
	}
	return true
}

func appendUniqueCondition(existing []CombinationCondition, condition CombinationCondition) []CombinationCondition {
	for _, value := range existing {
		if value == condition {
			return existing
		}
	}
	return append(existing, condition)
}

func combinationRuleControlID(rule CombinationRule) string {
	if rule.ControlID != "" {
		return rule.ControlID
	}
	return CombinationControlID
}

func cloneCombinationRules(rules []CombinationRule) []CombinationRule {
	if len(rules) == 0 {
		return nil
	}
	cloned := make([]CombinationRule, len(rules))
	for i := range rules {
		cloned[i] = rules[i]
		cloned[i].Conditions = append([]CombinationCondition(nil), rules[i].Conditions...)
	}
	return cloned
}

func cloneCombinationSources(sources []CombinationConditionSource) []CombinationConditionSource {
	if len(sources) == 0 {
		return nil
	}
	cloned := make([]CombinationConditionSource, len(sources))
	for i := range sources {
		cloned[i] = sources[i]
		cloned[i].ControlIDs = append([]string(nil), sources[i].ControlIDs...)
		cloned[i].RuleNames = append([]string(nil), sources[i].RuleNames...)
	}
	return cloned
}

// SetCombinationRules overrides the built-in combination rules for this
// processor. Passing an empty, non-nil slice disables post-scan combinations.
func (opap *OPAProcessor) SetCombinationRules(rules []CombinationRule) {
	opap.combinationRules = cloneCombinationRules(rules)
	opap.combinationRulesSet = true
}

// SetCombinationConditionSources overrides the control -> condition mapping
// used by this processor.
func (opap *OPAProcessor) SetCombinationConditionSources(sources []CombinationConditionSource) {
	opap.combinationSources = cloneCombinationSources(sources)
	opap.combinationSourcesSet = true
}

func (opap *OPAProcessor) effectiveCombinationRules() []CombinationRule {
	if opap.combinationRulesSet {
		return opap.combinationRules
	}
	return DefaultCombinationRules()
}

func (opap *OPAProcessor) effectiveCombinationSources() []CombinationConditionSource {
	if opap.combinationSourcesSet {
		return opap.combinationSources
	}
	return DefaultCombinationConditionSources()
}

// applyCombinationRisks runs the post-scan decision against the results that
// already have exceptions applied, adds synthetic combination controls to the
// affected resources, and then lets exceptions suppress the combination itself.
func (opap *OPAProcessor) applyCombinationRisks() {
	rules := opap.effectiveCombinationRules()
	if len(rules) == 0 {
		opap.CombinationEvaluation = CombinationEvaluation{Rules: rules, Hits: make(CombinationHitTable)}
		return
	}

	evaluation := EvaluateCombinationRules(opap.ResourcesResult, rules, opap.effectiveCombinationSources())
	if len(evaluation.Findings) == 0 {
		opap.CombinationEvaluation = evaluation
		return
	}

	ruleByID := make(map[string]CombinationRule, len(rules))
	for _, rule := range rules {
		ruleByID[rule.ID] = rule
	}

	comboControls := make(map[string]reporthandling.Control)
	for _, finding := range evaluation.Findings {
		rule := ruleByID[finding.RuleID]
		comboControls[combinationRuleControlID(rule)] = combinationPolicyControl(rule)
	}

	affected := make(map[string]struct{})
	for _, finding := range evaluation.Findings {
		affected[finding.ResourceID] = struct{}{}
	}
	for resourceID := range affected {
		result := opap.ResourcesResult[resourceID]
		result.AssociatedControls = removeControlsByID(result.AssociatedControls, comboControls)

		for _, finding := range evaluation.Findings {
			if finding.ResourceID != resourceID {
				continue
			}
			rule := ruleByID[finding.RuleID]
			controlID := combinationRuleControlID(rule)
			control := findOrCreateAssociatedControl(&result.AssociatedControls, controlID, rule.Name)
			if !containsAssociatedRule(control.ResourceAssociatedRules, finding.RuleID) {
				control.ResourceAssociatedRules = append(control.ResourceAssociatedRules, resourcesresults.ResourceAssociatedRule{
					Name:   finding.RuleID,
					Status: apis.StatusFailed,
					Paths:  combinationPaths(result, finding),
				})
			}
			control.SetStatus(comboControls[controlID])
		}
		opap.ResourcesResult[resourceID] = result
	}

	opap.applyCombinationExceptions(comboControls)
	opap.combinationControlSummaries(comboControls)

	active := scoreCombinationFindings(opap.ResourcesResult, evaluation.Findings)
	evaluation.ActiveFindings = active
	opap.CombinationEvaluation = evaluation
}

func (opap *OPAProcessor) applyCombinationExceptions(comboControls map[string]reporthandling.Control) {
	if len(opap.Exceptions) == 0 || len(comboControls) == 0 {
		return
	}

	for resourceID, result := range opap.ResourcesResult {
		var synthetic []resourcesresults.ResourceAssociatedControl
		for i := range result.AssociatedControls {
			if _, ok := comboControls[result.AssociatedControls[i].ControlID]; ok {
				synthetic = append(synthetic, result.AssociatedControls[i])
			}
		}
		if len(synthetic) == 0 {
			continue
		}

		resource, ok := opap.GetResource(resourceID)
		if !ok {
			continue
		}

		excepted := resourcesresults.Result{
			ResourceID:         resourceID,
			AssociatedControls: synthetic,
		}
		excepted.SetExceptions(resource, opap.Exceptions, opap.clusterName, comboControls)
		replacement := make(map[string]resourcesresults.ResourceAssociatedControl, len(excepted.AssociatedControls))
		for i := range excepted.AssociatedControls {
			replacement[excepted.AssociatedControls[i].ControlID] = excepted.AssociatedControls[i]
		}
		for i := range result.AssociatedControls {
			if updated, ok := replacement[result.AssociatedControls[i].ControlID]; ok {
				result.AssociatedControls[i] = updated
			}
		}
		opap.ResourcesResult[resourceID] = result
	}
}

func (opap *OPAProcessor) combinationControlSummaries(comboControls map[string]reporthandling.Control) {
	if opap.Report == nil {
		return
	}
	if opap.Report.SummaryDetails.Controls == nil {
		opap.Report.SummaryDetails.Controls = make(reportsummary.ControlSummaries)
	}
	if opap.AllPolicies == nil {
		opap.AllPolicies = cautils.NewPolicies()
	}
	if opap.AllPolicies.Controls == nil {
		opap.AllPolicies.Controls = make(map[string]reporthandling.Control)
	}

	for controlID, control := range comboControls {
		if _, ok := opap.Report.SummaryDetails.Controls[controlID]; !ok {
			opap.Report.SummaryDetails.Controls[controlID] = reportsummary.ControlSummary{
				Name:        control.Name,
				ControlID:   controlID,
				ScoreFactor: control.BaseScore,
				Description: control.Description,
				Remediation: control.Remediation,
			}
		}
		opap.AllPolicies.Controls[controlID] = control
	}
}

func combinationPolicyControl(rule CombinationRule) reporthandling.Control {
	controlID := combinationRuleControlID(rule)
	return reporthandling.Control{
		ControlID:   controlID,
		Description: rule.Description,
		Remediation: rule.Remediation,
		BaseScore:   rule.BaseScore,
		PortalBase: armotypes.PortalBase{
			Name: rule.Name,
		},
	}
}

func removeControlsByID(controls []resourcesresults.ResourceAssociatedControl, remove map[string]reporthandling.Control) []resourcesresults.ResourceAssociatedControl {
	if len(remove) == 0 {
		return controls
	}
	kept := controls[:0]
	for i := range controls {
		if _, ok := remove[controls[i].ControlID]; ok {
			continue
		}
		kept = append(kept, controls[i])
	}
	return kept
}

func findOrCreateAssociatedControl(controls *[]resourcesresults.ResourceAssociatedControl, controlID, name string) *resourcesresults.ResourceAssociatedControl {
	for i := range *controls {
		if (*controls)[i].ControlID == controlID {
			if (*controls)[i].Name == "" {
				(*controls)[i].Name = name
			}
			return &(*controls)[i]
		}
	}
	*controls = append(*controls, resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Name:      name,
	})
	return &(*controls)[len(*controls)-1]
}

func containsAssociatedRule(rules []resourcesresults.ResourceAssociatedRule, name string) bool {
	for i := range rules {
		if rules[i].Name == name {
			return true
		}
	}
	return false
}

func combinationPaths(result resourcesresults.Result, finding CombinationFinding) []armotypes.PosturePaths {
	paths := make([]armotypes.PosturePaths, 0)
	seen := make(map[string]struct{})
	for _, hit := range finding.Evidence {
		control := findControlByID(result.AssociatedControls, hit.ControlID)
		if control == nil || !control.GetStatus(nil).IsFailed() {
			continue
		}
		for i := range control.ResourceAssociatedRules {
			rule := &control.ResourceAssociatedRules[i]
			if !rule.GetStatus(nil).IsFailed() {
				continue
			}
			if len(hit.RuleNames) > 0 && !containsString(hit.RuleNames, rule.Name) {
				continue
			}
			for _, path := range rule.Paths {
				key := path.FailedPath + "\x00" + path.DeletePath + "\x00" + path.ReviewPath + "\x00" + path.FixPath.Path
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func findControlByID(controls []resourcesresults.ResourceAssociatedControl, controlID string) *resourcesresults.ResourceAssociatedControl {
	for i := range controls {
		if controls[i].ControlID == controlID {
			return &controls[i]
		}
	}
	return nil
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func scoreCombinationFindings(resourcesResult map[string]resourcesresults.Result, findings []CombinationFinding) []CombinationFinding {
	active := make([]CombinationFinding, 0, len(findings))
	for i := range findings {
		finding := &findings[i]
		result, ok := resourcesResult[finding.ResourceID]
		if !ok {
			finding.Exempted = false
			active = append(active, *finding)
			continue
		}
		finding.Exempted = true
		for i := range result.AssociatedControls {
			control := &result.AssociatedControls[i]
			if control.ControlID != finding.ControlID {
				continue
			}
			for j := range control.ResourceAssociatedRules {
				rule := &control.ResourceAssociatedRules[j]
				if rule.Name == finding.RuleID && rule.GetStatus(nil).IsFailed() {
					finding.Exempted = false
				}
			}
		}
		if !finding.Exempted {
			active = append(active, *finding)
		}
	}
	// Preserve the raw trail with the exemption marker even when the finding
	// was suppressed, so callers can inspect why it did not become active.
	for i := range findings {
		for _, candidate := range active {
			if candidate.RuleID == findings[i].RuleID && candidate.ResourceID == findings[i].ResourceID {
				findings[i].Exempted = false
				break
			}
		}
	}
	return active
}

// Also expose a string form for logs and JSON consumers that want a stable
// condition label without importing the enum type.
func (c CombinationCondition) String() string {
	return string(c)
}
