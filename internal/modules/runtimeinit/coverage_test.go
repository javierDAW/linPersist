package runtimeinit

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestPlumbingIsMatchedByContent(t *testing.T) {
	const dir = "/usr/lib/python3/dist-packages/"
	files := map[string]string{
		"distutils-precedence.pth": "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n",
		"__editable__.p-1.pth":     "import __editable___p_1_finder; __editable___p_1_finder.install('p')\n",
		"__editable__.evil.pth":    "import os; os.system('/tmp/p')\n",
		"sneaky.pth":               "import _virtualenv; import os; os.system('/tmp/p')\n",
		"path.pth":                 "/opt/lib\n",
	}
	tree := map[string]string{}
	for n, b := range files {
		tree[dir[1:]+n] = b
	}
	recs := testutil.Collect(t, New(Options{Root: testutil.Tree(t, tree)}))
	for n, want := range map[string]int{
		"distutils-precedence.pth": 0, "__editable__.p-1.pth": 0, "path.pth": 0, "__editable__.evil.pth": 1, "sneaky.pth": 1,
	} {
		if got := len(testutil.Find(recs, dir+n)); got != want {
			t.Errorf("%s: %d records, want %d", n, got, want)
		}
	}
}
