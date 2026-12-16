/*
Copyright 2026 The KEDA Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package keda

import (
	"slices"
	"testing"

	mf "github.com/manifestival/manifestival"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kedacore/keda-olm-operator/resources"
)

func TestParseManifestsFromFileOmitsOperandAggregatedClusterRoles(t *testing.T) {
	operand, err := resources.GetResourcesManifest()
	if err != nil {
		t.Fatal(err)
	}
	upstreamRoles := make([]unstructured.Unstructured, 2)
	for i, name := range []string{"keda:edit", "keda:view"} {
		upstreamRoles[i].SetAPIVersion("rbac.authorization.k8s.io/v1")
		upstreamRoles[i].SetKind("ClusterRole")
		upstreamRoles[i].SetName(name)
	}
	upstream, err := mf.ManifestFrom(mf.Slice(upstreamRoles))
	if err != nil {
		t.Fatal(err)
	}
	general, controller, metrics, webhooks, monitoring, err := parseManifestsFromFile(operand.Append(upstream), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, manifest := range []mf.Manifest{general, controller, metrics, webhooks, monitoring} {
		for _, resource := range manifest.Resources() {
			name := resource.GetName()
			if resource.GetKind() == "ClusterRole" && (name == "keda:edit" || name == "keda:view") {
				t.Errorf("unexpected operand ClusterRole %s", name)
			}
		}
	}
	if !slices.ContainsFunc(metrics.Resources(), func(resource unstructured.Unstructured) bool {
		return resource.GetKind() == "ClusterRole" && resource.GetName() == "keda-external-metrics-reader"
	}) {
		t.Error("metrics manifest is missing the keda-external-metrics-reader ClusterRole")
	}
}
