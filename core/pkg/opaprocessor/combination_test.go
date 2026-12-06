package opaprocessor

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func failedCombinationControl(controlID string) resourcesresults.ResourceAssociatedControl {
	return resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Name:      controlID,
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Name:   "rule-" + controlID,
			Status: apis.StatusFailed,
		}},
	}
}

func combinationResult(resourceID string, additional ...resourcesresults.ResourceAssociatedControl) resourcesresults.Result {
	controls := []resourcesresults.ResourceAssociatedControl{
		failedCombinationControl("C-0057"),
		failedCombinationControl("C-0048"),
		failedCombinationControl("C-0041"),
	}
	controls = append(controls, additional...)
	return resourcesresults.Result{ResourceID: resourceID, AssociatedControls: controls}
}

func TestEvaluateCombinations_SingleConditionDoesNotHit(t *testing.T) {
	evaluation := EvaluateCombinations(map[string]resourcesresults.Result{
		"pod": {
			ResourceID: "pod",
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedCombinationControl("C-0057"),
			},
		},
	})

	require.Empty(t, evaluation.Findings)
	require.Empty(t, evaluation.ActiveFindings)
	require.Len(t, evaluation.Hits, 1)
	require.Len(t, evaluation.Hits.HitsFor("C-0057", CombinationConditionPrivileged), 1)
}

func TestEvaluateCombinations_MissingConditionDoesNotHit(t *testing.T) {
	evaluation := EvaluateCombinations(map[string]resourcesresults.Result{
		"pod": {
			ResourceID: "pod",
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedCombinationControl("C-0057"),
				failedCombinationControl("C-0048"),
			},
		},
	})

	require.Empty(t, evaluation.Findings)
	_, sharedNamespace := evaluation.Hits["C-0041"]
	require.False(t, sharedNamespace)
}

func TestEvaluateCombinations_MultipleHitsForOneConditionProduceOneFinding(t *testing.T) {
	evaluation := EvaluateCombinations(map[string]resourcesresults.Result{
		"pod": combinationResult("pod",
			failedCombinationControl("C-0193"),
			failedCombinationControl("C-0045"),
			failedCombinationControl("C-0038"),
		),
	})

	require.Len(t, evaluation.Findings, 1)
	assert.Equal(t, CombinationRuleName, evaluation.Findings[0].RuleID)
	assert.Equal(t, []CombinationCondition{
		CombinationConditionPrivileged,
		CombinationConditionHostMount,
		CombinationConditionSharedNamespace,
	}, evaluation.Findings[0].Conditions)

	// The table keeps every source control's evidence, while the finding is
	// still one finding for the resource.
	assert.Len(t, evaluation.Hits.Rows(), 6)
	assert.Len(t, evaluation.Hits.HitsFor("C-0057", CombinationConditionPrivileged), 1)
	assert.Len(t, evaluation.Hits.HitsFor("C-0193", CombinationConditionPrivileged), 1)
}

func TestUpdateResults_CombinationFindingIsReported(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "escape-pod", "namespace": "default"},
		"spec": map[string]any{
			"hostPID": true,
			"containers": []any{map[string]any{
				"name":  "app",
				"image": "nginx",
				"securityContext": map[string]any{
					"privileged": true,
				},
			}},
		},
	})
	session := cautils.NewOPASessionObjMock()
	session.AllResources[pod.GetID()] = pod
	session.ResourcesResult[pod.GetID()] = combinationResult(pod.GetID())
	session.AllPolicies = &cautils.Policies{Controls: map[string]reporthandling.Control{
		"C-0057": {ControlID: "C-0057", BaseScore: 9},
		"C-0048": {ControlID: "C-0048", BaseScore: 7},
		"C-0041": {ControlID: "C-0041", BaseScore: 7},
	}}
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0057": {ControlID: "C-0057"},
		"C-0048": {ControlID: "C-0048"},
		"C-0041": {ControlID: "C-0041"},
	}

	opap := &OPAProcessor{OPASessionObj: session}
	opap.updateResults(context.Background())

	result := session.ResourcesResult[pod.GetID()]
	combo := findControl(result.AssociatedControls, CombinationControlID)
	require.NotNil(t, combo)
	require.Len(t, combo.ResourceAssociatedRules, 1)
	assert.Equal(t, CombinationRuleName, combo.ResourceAssociatedRules[0].Name)
	assert.Equal(t, apis.StatusFailed, combo.GetStatus(nil).Status())
	summary := session.Report.SummaryDetails.Controls[CombinationControlID]
	assert.Equal(t, 1, summary.StatusCounters.Failed())
	assert.Len(t, opap.CombinationEvaluation.Findings, 1)
}

func TestUpdateResults_CombinationIsExempted(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "exempt-pod", "namespace": "default"},
	})
	session := cautils.NewOPASessionObjMock()
	session.AllResources[pod.GetID()] = pod
	session.ResourcesResult[pod.GetID()] = combinationResult(pod.GetID())
	session.AllPolicies = &cautils.Policies{Controls: map[string]reporthandling.Control{
		"C-0057": {ControlID: "C-0057"},
		"C-0048": {ControlID: "C-0048"},
		"C-0041": {ControlID: "C-0041"},
	}}
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0057": {ControlID: "C-0057"},
		"C-0048": {ControlID: "C-0048"},
		"C-0041": {ControlID: "C-0041"},
	}
	session.Exceptions = []armotypes.PostureExceptionPolicy{{
		PortalBase: armotypes.PortalBase{Name: "allow-combination"},
		Actions:    []armotypes.PostureExceptionPolicyActions{armotypes.Disable},
		Resources: []identifiers.PortalDesignator{{
			DesignatorType: identifiers.DesignatorAttributes,
			Attributes:     map[string]string{"kind": "Pod", "name": "exempt-pod"},
		}},
		PosturePolicies: []armotypes.PosturePolicy{{ControlID: CombinationControlID}},
	}}

	opap := &OPAProcessor{OPASessionObj: session}
	opap.updateResults(context.Background())

	result := session.ResourcesResult[pod.GetID()]
	combo := findControl(result.AssociatedControls, CombinationControlID)
	require.NotNil(t, combo)
	assert.True(t, combo.GetStatus(nil).IsPassed(), "the combination control must be exempted")
	require.Len(t, combo.ResourceAssociatedRules, 1)
	require.Len(t, combo.ResourceAssociatedRules[0].Exception, 1)
	require.Len(t, opap.CombinationEvaluation.Findings, 1)
	assert.True(t, opap.CombinationEvaluation.Findings[0].Exempted)
	require.Empty(t, opap.CombinationEvaluation.ActiveFindings)
}

func TestUpdateResults_ExemptedSourceConditionSuppressesCombination(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "source-exempt-pod", "namespace": "default"},
	})
	session := cautils.NewOPASessionObjMock()
	session.AllResources[pod.GetID()] = pod
	session.ResourcesResult[pod.GetID()] = combinationResult(pod.GetID())
	session.AllPolicies = &cautils.Policies{Controls: map[string]reporthandling.Control{
		"C-0057": {ControlID: "C-0057"},
		"C-0048": {ControlID: "C-0048"},
		"C-0041": {ControlID: "C-0041"},
	}}
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0057": {ControlID: "C-0057"},
		"C-0048": {ControlID: "C-0048"},
		"C-0041": {ControlID: "C-0041"},
	}
	session.Exceptions = []armotypes.PostureExceptionPolicy{{
		PortalBase: armotypes.PortalBase{Name: "allow-hostpath"},
		Actions:    []armotypes.PostureExceptionPolicyActions{armotypes.Disable},
		Resources: []identifiers.PortalDesignator{{
			DesignatorType: identifiers.DesignatorAttributes,
			Attributes:     map[string]string{"kind": "Pod", "name": "source-exempt-pod"},
		}},
		PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0048"}},
	}}

	opap := &OPAProcessor{OPASessionObj: session}
	opap.updateResults(context.Background())

	result := session.ResourcesResult[pod.GetID()]
	assert.Nil(t, findControl(result.AssociatedControls, CombinationControlID))
	require.Empty(t, opap.CombinationEvaluation.Findings)
}

func TestCombinationEvaluation_1000ControlItemsUnder500ms(t *testing.T) {
	const controlItems = 1000
	sources := make([]CombinationConditionSource, 0, controlItems)
	controls := make([]resourcesresults.ResourceAssociatedControl, 0, controlItems)
	conditions := []CombinationCondition{
		CombinationConditionPrivileged,
		CombinationConditionHostMount,
		CombinationConditionSharedNamespace,
	}
	for i := 0; i < controlItems; i++ {
		controlID := fmt.Sprintf("C-TEST-%04d", i)
		condition := conditions[i%len(conditions)]
		sources = append(sources, CombinationConditionSource{Condition: condition, ControlIDs: []string{controlID}})
		controls = append(controls, failedCombinationControl(controlID))
	}
	rules := []CombinationRule{{
		ID:         "performance",
		ControlID:  "C-PERF",
		Name:       "performance",
		Conditions: conditions,
	}}

	started := time.Now()
	evaluation := EvaluateCombinationRules(map[string]resourcesresults.Result{
		"pod": {ResourceID: "pod", AssociatedControls: controls},
	}, rules, sources)
	elapsed := time.Since(started)

	require.Len(t, evaluation.Findings, 1)
	require.Len(t, evaluation.Hits, controlItems)
	assert.Less(t, elapsed, 500*time.Millisecond, "1000 control-item combination evaluation must stay under 500ms")
}

func BenchmarkCombinationEvaluation1000ControlItems(b *testing.B) {
	const controlItems = 1000
	sources := make([]CombinationConditionSource, 0, controlItems)
	controls := make([]resourcesresults.ResourceAssociatedControl, 0, controlItems)
	conditions := []CombinationCondition{
		CombinationConditionPrivileged,
		CombinationConditionHostMount,
		CombinationConditionSharedNamespace,
	}
	for i := 0; i < controlItems; i++ {
		controlID := fmt.Sprintf("C-TEST-%04d", i)
		condition := conditions[i%len(conditions)]
		sources = append(sources, CombinationConditionSource{Condition: condition, ControlIDs: []string{controlID}})
		controls = append(controls, failedCombinationControl(controlID))
	}
	rules := []CombinationRule{{
		ID:         "performance",
		ControlID:  "C-PERF",
		Name:       "performance",
		Conditions: conditions,
	}}
	results := map[string]resourcesresults.Result{
		"pod": {ResourceID: "pod", AssociatedControls: controls},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		EvaluateCombinationRules(results, rules, sources)
	}
}

func findControl(controls []resourcesresults.ResourceAssociatedControl, controlID string) *resourcesresults.ResourceAssociatedControl {
	for i := range controls {
		if controls[i].ControlID == controlID {
			return &controls[i]
		}
	}
	return nil
}
