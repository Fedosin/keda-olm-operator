//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const olmRoleAggregationLabelPrefix = "rbac.authorization.k8s.io/aggregate-to-"

var (
	olmConfigGVK        = schema.GroupVersionKind{Group: "operators.coreos.com", Version: "v1", Kind: "OLMConfig"}
	crdGVK              = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}
	roleAggregationPath = []string{"spec", "features", "roleAggregation"}
	projectRoles        = []string{"admin", "edit", "view"}
	cmaAPIs             = []struct {
		group         string
		resource      string
		namespaced    bool
		projectAccess bool
	}{
		{group: "keda.sh", resource: "scaledobjects", namespaced: true, projectAccess: true},
		{group: "keda.sh", resource: "scaledjobs", namespaced: true, projectAccess: true},
		{group: "keda.sh", resource: "triggerauthentications", namespaced: true, projectAccess: true},
		{group: "keda.sh", resource: "clustertriggerauthentications"},
		{group: "keda.sh", resource: "kedacontrollers", namespaced: true},
		{group: "eventing.keda.sh", resource: "cloudeventsources", namespaced: true},
		{group: "eventing.keda.sh", resource: "clustercloudeventsources"},
		{group: "http.keda.sh", resource: "interceptorroutes", namespaced: true},
		{group: "http.keda.sh", resource: "httpscaledobjects", namespaced: true},
	}
)

func verifyCMAProjectRoleAggregation(t *testing.T, c client.Client) {
	t.Helper()
	ctx := t.Context()
	if !supportsOLMRoleAggregation(t, c) {
		t.Skip("OLMConfig does not support spec.features.roleAggregation")
	}

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "cma-e2e-rbac-"}}
	if err := c.Create(ctx, ns); err != nil {
		t.Fatalf("creating RBAC test namespace: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), pollTimeout)
		defer cancel()
		if err := client.IgnoreNotFound(c.Delete(cleanupCtx, ns)); err != nil {
			t.Errorf("deleting RBAC test namespace %s: %v", ns.Name, err)
		}
	})
	for _, role := range projectRoles {
		binding := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "cma-e2e-" + role, Namespace: ns.Name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
			Subjects: []rbacv1.Subject{{
				APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: ns.Name + ":" + role,
			}},
		}
		if err := c.Create(ctx, binding); err != nil {
			t.Fatalf("creating %s RoleBinding: %v", role, err)
		}
	}

	disableOLMRoleAggregation(t, c)
	if err := waitForOLMRoleAggregation(ctx, c, false); err != nil {
		t.Fatalf("OLM did not remove its default-role aggregation labels: %v", err)
	}

	for _, role := range projectRoles {
		step(t, "review permissions for "+role, func(t *testing.T) {
			verifyCMAProjectRoleAccess(t, c, ns.Name, role)
		})
	}
}

func supportsOLMRoleAggregation(t *testing.T, c client.Client) bool {
	t.Helper()
	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(crdGVK)
	if err := c.Get(t.Context(), client.ObjectKey{Name: "olmconfigs.operators.coreos.com"}, crd); err != nil {
		if apierrors.IsNotFound(err) {
			return false
		}
		t.Fatalf("reading OLMConfig CRD: %v", err)
	}
	versions, _, err := unstructured.NestedSlice(crd.Object, "spec", "versions")
	if err != nil {
		t.Fatalf("reading OLMConfig CRD versions: %v", err)
	}
	for _, entry := range versions {
		version, ok := entry.(map[string]any)
		if !ok || version["name"] != olmConfigGVK.Version || version["served"] != true {
			continue
		}
		_, found, err := unstructured.NestedMap(version, "schema", "openAPIV3Schema", "properties",
			"spec", "properties", "features", "properties", "roleAggregation", "properties", "disable")
		if err != nil {
			t.Fatalf("reading the OLM role aggregation schema: %v", err)
		}
		return found
	}
	return false
}

func disableOLMRoleAggregation(t *testing.T, c client.Client) {
	t.Helper()
	ctx := t.Context()
	config := &unstructured.Unstructured{}
	config.SetGroupVersionKind(olmConfigGVK)
	key := client.ObjectKey{Name: "cluster"}
	policy := map[string]any{"disable": true}
	err := c.Get(ctx, key, config)
	if apierrors.IsNotFound(err) {
		config.SetName(key.Name)
		if err := unstructured.SetNestedMap(config.Object, policy, roleAggregationPath...); err != nil {
			t.Fatalf("initializing OLM role aggregation settings: %v", err)
		}
		if err := c.Create(ctx, config); err != nil {
			t.Fatalf("creating temporary OLMConfig: %v", err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), pollTimeout)
			defer cancel()
			uid := config.GetUID()
			if err := client.IgnoreNotFound(c.Delete(cleanupCtx, config, client.Preconditions{UID: &uid})); err != nil {
				t.Errorf("deleting temporary OLMConfig: %v", err)
				return
			}
			if err := waitForOLMRoleAggregation(cleanupCtx, c, true); err != nil {
				t.Errorf("waiting for restored OLM role aggregation: %v", err)
			}
		})
		return
	}
	if err != nil {
		t.Fatalf("reading OLMConfig %s: %v", key, err)
	}
	original, _, err := unstructured.NestedMap(config.Object, roleAggregationPath...)
	if err != nil {
		t.Fatalf("reading initial OLM role aggregation settings: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), pollTimeout)
		defer cancel()
		if err := updateOLMRoleAggregation(cleanupCtx, c, original); err != nil {
			t.Errorf("restoring OLM role aggregation settings: %v", err)
			return
		}
		if original["disable"] != true {
			if err := waitForOLMRoleAggregation(cleanupCtx, c, true); err != nil {
				t.Errorf("waiting for restored OLM role aggregation: %v", err)
			}
		}
	})

	// Replace the entire policy so an existing enableAPIs exception cannot supply the tested grants.
	if err := updateOLMRoleAggregation(ctx, c, policy); err != nil {
		t.Fatalf("disabling OLM role aggregation: %v", err)
	}
}

func updateOLMRoleAggregation(ctx context.Context, c client.Client, policy map[string]any) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		config := &unstructured.Unstructured{}
		config.SetGroupVersionKind(olmConfigGVK)
		if err := c.Get(ctx, client.ObjectKey{Name: "cluster"}, config); err != nil {
			return err
		}
		if policy == nil {
			unstructured.RemoveNestedField(config.Object, roleAggregationPath...)
		} else if err := unstructured.SetNestedMap(config.Object, policy, roleAggregationPath...); err != nil {
			return err
		}
		return c.Update(ctx, config)
	})
}

func waitForOLMRoleAggregation(ctx context.Context, c client.Client, enabled bool) error {
	var pendingRole string
	err := wait.PollUntilContextTimeout(ctx, pollInterval, pollTimeout, true, func(ctx context.Context) (bool, error) {
		var roles rbacv1.ClusterRoleList
		if err := c.List(ctx, &roles, client.HasLabels{"olm.managed"}); err != nil {
			return false, err
		}
		for _, role := range roles.Items {
			suffix := role.Name[strings.LastIndex(role.Name, "-")+1:]
			// The separately generated CRD discovery roles end in crdview and always aggregate.
			if !slices.Contains(projectRoles, suffix) {
				continue
			}
			for _, api := range cmaAPIs {
				if strings.HasPrefix(role.Name, api.resource+"."+api.group+"-") &&
					(role.Labels[olmRoleAggregationLabelPrefix+suffix] == "true") != enabled {
					pendingRole = role.Name
					return false, nil
				}
			}
		}
		return true, nil
	})
	if err != nil && pendingRole != "" {
		return fmt.Errorf("ClusterRole %s aggregation did not become %t: %w", pendingRole, enabled, err)
	}
	return err
}

func verifyCMAProjectRoleAccess(t *testing.T, c client.Client, project, role string) {
	t.Helper()
	user := project + ":" + role
	var pending string
	err := wait.PollUntilContextTimeout(t.Context(), pollInterval, pollTimeout, true, func(ctx context.Context) (bool, error) {
		for _, api := range cmaAPIs {
			ns := ""
			if api.namespaced {
				ns = project
			}
			for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"} {
				read := verb == "get" || verb == "list" || verb == "watch"
				want := api.projectAccess && (read || (role != "view" && verb != "deletecollection"))
				attributes := authorizationv1.ResourceAttributes{
					Group: api.group, Resource: api.resource, Namespace: ns, Verb: verb,
				}
				allowed, err := canAccessCMAResource(ctx, c, user, attributes)
				if err != nil {
					return false, err
				}
				if allowed != want {
					pending = fmt.Sprintf("%s on %s.%s in namespace %q was allowed=%t, want %t", verb, api.resource, api.group, ns, allowed, want)
					return false, nil
				}
				if want {
					attributes.Namespace = namespace
					allowed, err := canAccessCMAResource(ctx, c, user, attributes)
					if err != nil {
						return false, err
					}
					if allowed {
						pending = fmt.Sprintf("%s on %s.%s was allowed in another namespace %q", verb, api.resource, api.group, attributes.Namespace)
						return false, nil
					}
				}
			}
		}
		return true, nil
	})
	if err != nil {
		t.Fatalf("checking access for %s (%s): %v", role, pending, err)
	}
}

func canAccessCMAResource(ctx context.Context, c client.Client, user string, attributes authorizationv1.ResourceAttributes) (bool, error) {
	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:               user,
			Groups:             []string{"system:authenticated"},
			ResourceAttributes: &attributes,
		},
	}
	if err := c.Create(ctx, sar); err != nil {
		return false, err
	}
	if sar.Status.EvaluationError != "" {
		return false, fmt.Errorf("evaluating %s on %s.%s: %s", attributes.Verb, attributes.Resource, attributes.Group, sar.Status.EvaluationError)
	}
	return sar.Status.Allowed, nil
}
