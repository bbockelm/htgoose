package agent

import "testing"

func TestParseSBatchJobID(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		err  bool
	}{
		{
			name: "parsable plain",
			in:   "12345\n",
			want: "12345",
		},
		{
			name: "parsable with cluster suffix",
			in:   "12345;cluster\n",
			want: "12345;cluster",
		},
		{
			name: "parsable array element",
			in:   "12345_4\n",
			want: "12345_4",
		},
		{
			name: "freetext fallback",
			in:   "Submitted batch job 98765\n",
			want: "98765",
		},
		{
			name: "freetext with leading warning",
			in:   "sbatch: warning: something\nSubmitted batch job 555\n",
			want: "555",
		},
		{
			name: "empty",
			in:   "",
			err:  true,
		},
		{
			name: "garbage",
			in:   "sbatch: error: invalid script\n",
			err:  true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseSBatchJobID(c.in)
			if c.err {
				if err == nil {
					t.Errorf("expected error; got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("got %q; want %q", got, c.want)
			}
		})
	}
}
