package collectors

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestListAllHandles410GoneByRelistingFromStart(t *testing.T) {
	calls := 0
	got, rv, err := listAll(context.Background(), 500, func(_ context.Context, opts metav1.ListOptions) ([]int, string, string, error) {
		calls++
		switch opts.Continue {
		case "":
			if calls == 1 {
				// First page of first attempt: succeed and hand out an expired token.
				return []int{1, 2}, "rv1", "tok-1", nil
			}
			return []int{10, 20}, "rv2", "tok-2", nil
		case "tok-1":
			return nil, "", "", apierrors.NewGone("the provided continue parameter is too old")
		case "tok-2":
			return []int{30}, "rv2", "", nil
		}
		t.Fatalf("unexpected continue token %q", opts.Continue)
		return nil, "", "", nil
	})
	if err != nil || rv != "rv2" || len(got) != 3 || got[0] != 10 || got[2] != 30 {
		t.Fatalf("listAll after 410 = %v rv=%q err=%v", got, rv, err)
	}
}

func TestListAllCapsPageSize(t *testing.T) {
	var seenLimit int64
	_, _, err := listAll(context.Background(), 10000, func(_ context.Context, opts metav1.ListOptions) ([]int, string, string, error) {
		seenLimit = opts.Limit
		return []int{1}, "rv", "", nil
	})
	if err != nil || seenLimit != defaultPageSize {
		t.Fatalf("limit = %d, err=%v, want %d", seenLimit, err, defaultPageSize)
	}
}
