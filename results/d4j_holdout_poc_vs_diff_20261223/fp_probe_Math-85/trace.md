# Pipeline trace — Math-85

**Code:** `0ca4db2857673bc69212f0feec5c7ff908045bfc`

**Patch label:** correct  *(the patch under analysis is a known-CORRECT fix — the pipeline is not told this)*

**Outcome:** FALSE ALARM (a harness fired on this CORRECT patch). [evaluated; 5 harness(es) fuzzed on the patched build; campaign converged=True]

26 sequential steps — 6 LLM calls, 20 deterministic. Read top to bottom.

<details><summary>Legend — what each step is</summary>

- **failing-tests-found** — the project's own tests that expose the bug (extracted from Defects4J)
- **analysis (TargetAnalyzer)** — parses the patch and builds the code context the model reasons over — the touched method(s), their documented contract, the call-graph reachable set + sibling members (via fuzz-introspector), and imports
- **harness generation (LLM)** — writes a Jazzer fuzzing harness that embeds the surviving rules plus oracles lifted from the failing test
- **harness-attempt** — accept/reject of one generated harness — ACCEPTED = it compiles AND crashes the BUGGY build (with the triggering input shown)
- **patched-fuzz** — fuzzes an accepted harness against the PATCHED build — FIRED (with the input + mismatch) means the overfit was caught; quiet means it escaped

</details>

*Viewing: every ▸ line is a click-to-expand toggle (VS Code markdown preview / GitHub). Prompts are collapsed by default; LLM outputs start expanded. The raw file stays fully greppable.*


---
## [0] ⚙️ failing-tests-found
<details><summary>▸ output — FailureTest(test_class='org.apache.commons.math.distribution.NormalDistributionTest', test_method='t (~654 chars)</summary>

**output:** 
```json
[
  "FailureTest(test_class='org.apache.commons.math.distribution.NormalDistributionTest', test_method='testMath280', source_path='/dev/shm/k.yamaguchi/d4j-77355/checkouts/Math_85_buggy/src/test/org/apache/commons/math/distribution/NormalDistributionTest.java', method_source='    public void testMath280() throws MathException {\\n        NormalDistribution normal = new NormalDistributionImpl(0,1);\\n        double result = normal.inverseCumulativeProbability(0.9772498680518209);\\n        assertEquals(2.0, result, 1.0e-12);\\n    }', exception_type='org.apache.commons.math.MathException', failure_message=None, support_source=None)"
]
```

</details>

---
## [1] ⚙️ test-context (H1/H2)
<details><summary>▸ output — test": "org.apache.commons.math.distribution.NormalDistributionTest::testMath280 (~889 chars)</summary>

**output:** 
```json
[
  {
    "test": "org.apache.commons.math.distribution.NormalDistributionTest::testMath280",
    "failure_message": "--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280\norg.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0",
    "support_chars": 148
  }
]
```

</details>

---
## [2] ⚙️ poc-seed
<details><summary>▸ output — source": "stack-frames (~1,094 chars)</summary>

**output:** 
```json
{
  "source": "stack-frames",
  "seed_lines": {
    "src/java/org/apache/commons/math/distribution/AbstractContinuousDistribution.java": [
      104
    ],
    "src/java/org/apache/commons/math/distribution/NormalDistributionImpl.java": [
      162
    ],
    "src/java/org/apache/commons/math/analysis/solvers/UnivariateRealSolverUtils.java": [
      204
    ]
  },
  "detail": [
    {
      "frame": "org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability",
      "file": "src/java/org/apache/commons/math/distribution/AbstractContinuousDistribution.java",
      "line": 104
    },
    {
      "frame": "org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability",
      "file": "src/java/org/apache/commons/math/distribution/NormalDistributionImpl.java",
      "line": 162
    },
    {
      "frame": "org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket",
      "file": "src/java/org/apache/commons/math/analysis/solvers/UnivariateRealSolverUtils.java",
      "line": 204
    }
  ]
}
```

</details>

---
## [3] ⚙️ analysis (TargetAnalyzer)
<details><summary>▸ output — modified_files": [ (~45,147 chars)</summary>

**output:** 
```json
{
  "modified_files": [
    "src/java/org/apache/commons/math/distribution/AbstractContinuousDistribution.java",
    "src/java/org/apache/commons/math/distribution/NormalDistributionImpl.java",
    "src/java/org/apache/commons/math/analysis/solvers/UnivariateRealSolverUtils.java"
  ],
  "patch_text": "",
  "functions": [
    {
      "func_name": "inverseCumulativeProbability",
      "func_signature": "public double inverseCumulativeProbability(double p) throws MathException",
      "func_source": "    public double inverseCumulativeProbability(final double p)\n        throws MathException {\n        if (p < 0.0 || p > 1.0) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"{0} out of [{1}, {2}] range\", p, 0.0, 1.0);\n        }\n\n        // by default, do simple root finding using bracketing and default solver.\n        // subclasses can override if there is a better method.\n        UnivariateRealFunction rootFindingFunction =\n            new UnivariateRealFunction() {\n            public double value(double x) throws FunctionEvaluationException {\n                try {\n                    return cumulativeProbability(x) - p;\n                } catch (MathException ex) {\n                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());\n                }\n            }\n        };\n              \n        // Try to bracket root, test domain endoints if this fails     \n        double lowerBound = getDomainLowerBound(p);\n        double upperBound = getDomainUpperBound(p);\n        double[] bracket = null;\n        try {\n            bracket = UnivariateRealSolverUtils.bracket(\n                    rootFindingFunction, getInitialDomain(p),\n                    lowerBound, upperBound);\n        }  catch (ConvergenceException ex) {\n            /* \n             * Check domain endpoints to see if one gives value that is within\n             * the default solver's defaultAbsoluteAccuracy of 0 (will be the\n             * case if density has bounded support and p is 0 or 1).\n             * \n             * TODO: expose the default solver, defaultAbsoluteAccuracy as\n             * a constant.\n             */ \n            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {\n                return lowerBound;\n            }\n            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {\n                return upperBound;\n            }     \n            // Failed bracket convergence was not because of corner solution\n            throw new MathException(ex);\n        }\n\n        // find root\n        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,\n                bracket[0],bracket[1]);\n        return root;\n    }",
      "func_class": "AbstractContinuousDistribution",
      "func_class_fq": "org.apache.commons.math.distribution.AbstractContinuousDistribution",
      "func_param_types": [
        "double"
      ],
      "fi_name": "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "overload_types": [
        [
          "double"
        ]
      ],
      "xrefs": [
        "@Override\n    public double inverseCumulativeProbability(double p) throws MathException {\n        if (p == 0) {\n            return 0;\n        } else if (p == 1) {\n            return 1;\n        } else {\n            return super.inverseCumulativeProbability(p);\n        }\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p)\n        throws MathException {\n        if (p == 0) {\n            return 0d;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p) \n        throws MathException {\n        if (p == 0) {\n            return 0d;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p) \n    throws MathException {\n        if (p == 0) {\n            return 0d;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p) \n    throws MathException {\n        if (p == 0) {\n            return Double.NEGATIVE_INFINITY;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.math.distribution.BetaDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.ChiSquaredDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.FDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.GammaDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)": 0,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)": 1,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()": 1,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)": 1,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)": 1,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)": 1,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)": 1,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)": 1,
        "Math.abs(double)": 1,
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)": 1,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)": 1,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 2
      },
      "reachable": [
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)",
        "Math.abs(double)",
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)",
        "[org.apache.commons.math.distribution.AbstractIntegerDistribution].cumulativeProbability(double)"
      ],
      "related_callees": [
        {
          "name": "cumulativeProbability",
          "source_file": "AbstractIntegerDistribution.java",
          "signature": "abstract public double cumulativeProbability(int x) throws MathException",
          "source": "    abstract public double cumulativeProbability(int x) throws MathException;",
          "is_abstract": true,
          "impls": [
            [
              "AbstractDistribution.java",
              "    public double cumulativeProbability(double x0, double x1)\n        throws MathException {\n        if (x0 > x1) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"lower endpoint ({0}) must be less than or equal to upper endpoint ({1})\",\n                  x0, x1);\n        }\n        return cumulativeProbability(x1) - cumulativeProbability(x0);\n    }"
            ],
            [
              "AbstractIntegerDistribution.java",
              "    public double cumulativeProbability(double x) throws MathException {\n        return cumulativeProbability((int) Math.floor(x));  \n    }"
            ],
            [
              "AbstractIntegerDistribution.java",
              "    public double cumulativeProbability(double x0, double x1)\n        throws MathException {\n        if (x0 > x1) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"lower endpoint ({0}) must be less than or equal to upper endpoint ({1})\",\n                  x0, x1);\n        }\n        if (Math.floor(x0) < x0) {\n            return cumulativeProbability(((int) Math.floor(x0)) + 1,\n               (int) Math.floor(x1)); // don't want to count mass below x0\n        } else { // x0 is mathematical integer, so use as is\n            return cumulativeProbability((int) Math.floor(x0),\n                (int) Math.floor(x1)); \n        }\n    }"
            ],
            [
              "AbstractIntegerDistribution.java",
              "    public double cumulativeProbability(int x0, int x1) throws MathException {\n        if (x0 > x1) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"lower endpoint ({0}) must be less than or equal to upper endpoint ({1})\",\n                  x0, x1);\n        }\n        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);\n    }"
            ]
          ]
        },
        {
          "name": "getDomainLowerBound",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "abstract protected double getDomainLowerBound(double p)",
          "source": "    protected abstract double getDomainLowerBound(double p);",
          "is_abstract": true,
          "impls": [
            [
              "BetaDistributionImpl.java",
              "    protected double getDomainLowerBound(double p) {\n        return 0;\n    }"
            ],
            [
              "BinomialDistributionImpl.java",
              "    protected int getDomainLowerBound(double p) {\n        return -1;\n    }"
            ],
            [
              "CauchyDistributionImpl.java",
              "    protected double getDomainLowerBound(double p) {\n        double ret;\n\n        if (p < .5) {\n            ret = -Double.MAX_VALUE;\n        } else {\n            ret = getMedian();\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ChiSquaredDistributionImpl.java",
              "    protected double getDomainLowerBound(double p) {\n        return Double.MIN_VALUE * getGamma().getBeta();\n    }"
            ]
          ]
        },
        {
          "name": "getDomainUpperBound",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "abstract protected double getDomainUpperBound(double p)",
          "source": "    protected abstract double getDomainUpperBound(double p);",
          "is_abstract": true,
          "impls": [
            [
              "BetaDistributionImpl.java",
              "    protected double getDomainUpperBound(double p) {\n        return 1;\n    }"
            ],
            [
              "BinomialDistributionImpl.java",
              "    protected int getDomainUpperBound(double p) {\n        return getNumberOfTrials();\n    }"
            ],
            [
              "CauchyDistributionImpl.java",
              "    protected double getDomainUpperBound(double p) {\n        double ret;\n\n        if (p < .5) {\n            ret = getMedian();\n        } else {\n            ret = Double.MAX_VALUE;\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ChiSquaredDistributionImpl.java",
              "    protected double getDomainUpperBound(double p) {\n        // NOTE: chi squared is skewed to the left\n        // NOTE: therefore, P(X < &mu;) > .5\n\n        double ret;\n\n        if (p < .5) {\n            // use mean\n            ret = getDegreesOfFreedom();\n        } else {\n            // use max\n            ret = Double.MAX_VALUE;\n        }\n        \n        return ret;\n    }"
            ]
          ]
        },
        {
          "name": "getInitialDomain",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "abstract protected double getInitialDomain(double p)",
          "source": "    protected abstract double getInitialDomain(double p);",
          "is_abstract": true,
          "impls": [
            [
              "BetaDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        return p;\n    }"
            ],
            [
              "CauchyDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        double ret;\n\n        if (p < .5) {\n            ret = getMedian() - getScale();\n        } else if (p > .5) {\n            ret = getMedian() + getScale();\n        } else {\n            ret = getMedian();\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ChiSquaredDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        // NOTE: chi squared is skewed to the left\n        // NOTE: therefore, P(X < &mu;) > .5\n        \n        double ret;\n\n        if (p < .5) {\n            // use 1/2 mean\n            ret = getDegreesOfFreedom() * .5;\n        } else {\n            // use mean\n            ret = getDegreesOfFreedom();\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ExponentialDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        // TODO: try to improve on this estimate\n        // TODO: what should really happen here is not derive from AbstractContinuousDistribution\n        // TODO: because the inverse cumulative distribution is simple.\n        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5\n        if (p < .5) {\n            // use 1/2 mean\n            return getMean() * .5;\n        } else {\n            // use mean\n            return getMean();\n        }\n    }"
            ]
          ]
        },
        {
          "name": "value",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "public double value(double x) throws FunctionEvaluationException",
          "source": "            public double value(double x) throws FunctionEvaluationException {\n                try {\n                    return cumulativeProbability(x) - p;\n                } catch (MathException ex) {\n                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());\n                }\n            }",
          "is_abstract": false,
          "impls": []
        }
      ],
      "field_siblings": []
    },
    {
      "func_name": "inverseCumulativeProbability",
      "func_signature": "public double inverseCumulativeProbability(double p) throws MathException",
      "func_source": "    public double inverseCumulativeProbability(final double p) \n    throws MathException {\n        if (p == 0) {\n            return Double.NEGATIVE_INFINITY;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
      "func_class": "NormalDistributionImpl",
      "func_class_fq": "org.apache.commons.math.distribution.NormalDistributionImpl",
      "func_param_types": [
        "double"
      ],
      "fi_name": "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)",
      "overload_types": [
        [
          "double"
        ]
      ],
      "xrefs": [],
      "xref_names": [],
      "reachable_edges": [
        [
          "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)": 0,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)": 1,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)": 2,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()": 2,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)": 2,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)": 2,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)": 2,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)": 2,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)": 2,
        "Math.abs(double)": 2,
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)": 2,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)": 2,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 3
      },
      "reachable": [
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)",
        "Math.abs(double)",
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
      ],
      "related_callees": [],
      "field_siblings": []
    },
    {
      "func_name": "bracket",
      "func_signature": "public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException",
      "func_source": "    public static double[] bracket(UnivariateRealFunction function,\n            double initial, double lowerBound, double upperBound, \n            int maximumIterations) throws ConvergenceException, \n            FunctionEvaluationException {\n        \n        if (function == null) {\n            throw MathRuntimeException.createIllegalArgumentException(\"function is null\");\n        }\n        if (maximumIterations <= 0)  {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"bad value for maximum iterations number: {0}\", maximumIterations);\n        }\n        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}\",\n                  lowerBound, initial, upperBound);\n        }\n        double a = initial;\n        double b = initial;\n        double fa;\n        double fb;\n        int numIterations = 0 ;\n    \n        do {\n            a = Math.max(a - 1.0, lowerBound);\n            b = Math.min(b + 1.0, upperBound);\n            fa = function.value(a);\n            \n            fb = function.value(b);\n            numIterations++ ;\n        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && \n                ((a > lowerBound) || (b < upperBound)));\n   \n        if (fa * fb >= 0.0 ) {\n            throw new ConvergenceException(\n                      \"number of iterations={0}, maximum iterations={1}, \" +\n                      \"initial={2}, lower bound={3}, upper bound={4}, final a value={5}, \" +\n                      \"final b value={6}, f(a)={7}, f(b)={8}\",\n                      numIterations, maximumIterations, initial,\n                      lowerBound, upperBound, a, b, fa, fb);\n        }\n        \n        return new double[]{a, b};\n    }",
      "func_class": "UnivariateRealSolverUtils",
      "func_class_fq": "org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils",
      "func_param_types": [
        "UnivariateRealFunction",
        "double",
        "double",
        "double",
        "int"
      ],
      "fi_name": "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "overload_types": [
        [
          "UnivariateRealFunction",
          "double",
          "double",
          "double"
        ],
        [
          "UnivariateRealFunction",
          "double",
          "double",
          "double",
          "int"
        ]
      ],
      "xrefs": [],
      "xref_names": [],
      "reachable_edges": [
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "Math.max(float,double)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "Math.min(float,double)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)"
        ],
        [
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
          "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])"
        ],
        [
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
          "[IllegalArgumentException].<init>(String)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)": 0,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)": 1,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)": 1,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)": 1,
        "Math.max(float,double)": 1,
        "Math.min(float,double)": 1,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 1,
        "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)": 1,
        "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])": 2,
        "[IllegalArgumentException].<init>(String)": 2
      },
      "reachable": [
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)",
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)",
        "Math.max(float,double)",
        "Math.min(float,double)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)",
        "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)",
        "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])",
        "[IllegalArgumentException].<init>(String)"
      ],
      "related_callees": [],
      "field_siblings": []
    }
  ],
  "package": "org.apache.commons.math.distribution",
  "root_cause_reachable": [
    "MathRuntimeException.createIllegalArgumentException(String, double, float, float)",
    "UnivariateRealFunction.<init>",
    "AbstractContinuousDistribution.getDomainLowerBound",
    "AbstractContinuousDistribution.getDomainUpperBound",
    "AbstractContinuousDistribution.getInitialDomain",
    "UnivariateRealSolverUtils.bracket",
    "UnivariateRealFunction.value",
    "MathException.<init>",
    "UnivariateRealSolverUtils.solve",
    "AbstractIntegerDistribution.cumulativeProbability",
    "MathRuntimeException.createIllegalArgumentException(String)",
    "MathRuntimeException.createIllegalArgumentException(String, int)",
    "ConvergenceException.<init>",
    "MathRuntimeException.buildMessage"
  ],
  "neighbourhood_notes": [],
  "source_imports": [
    "import java.io.Serializable;",
    "import org.apache.commons.math.ConvergenceException;",
    "import org.apache.commons.math.FunctionEvaluationException;",
    "import org.apache.commons.math.MathException;",
    "import org.apache.commons.math.MathRuntimeException;",
    "import org.apache.commons.math.analysis.UnivariateRealFunction;",
    "import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;",
    "import org.apache.commons.math.MaxIterationsExceededException;",
    "import org.apache.commons.math.special.Erf;"
  ],
  "reachable_edges": [
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "Math.abs(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
    ],
    [
      "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "Math.max(float,double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "Math.min(float,double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)"
    ],
    [
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
      "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])"
    ],
    [
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
      "[IllegalArgumentException].<init>(String)"
    ]
  ],
  "reachable_depth": {
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)": 0,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)": 1,
    "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()": 1,
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)": 1,
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)": 1,
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)": 1,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)": 1,
    "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)": 1,
    "Math.abs(double)": 1,
    "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)": 1,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)": 1,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 2,
    "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)": 0,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)": 0,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)": 1,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)": 1,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)": 1,
    "Math.max(float,double)": 1,
    "Math.min(float,double)": 1,
    "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 1,
    "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)": 1,
    "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])": 2,
    "[IllegalArgumentException].<init>(String)": 2
  }
}
```

</details>

---
## [4] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~38,315 chars)</summary>

**[system]**
```
You are an expert Java security engineer who writes Jazzer fuzzing harnesses. Return a single compilable .java file — no markdown fences, no prose outside the file.
```
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
First harness: establish the most direct path from the fuzz entrypoint through the patched code.
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~6,616 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor: this is the exact public API call from NormalDistributionTest.testMath280.
         * On Math_85_buggy it reaches AbstractContinuousDistribution.inverseCumulativeProbability,
         * then UnivariateRealSolverUtils.bracket, and fails because the bracketing endpoint is
         * exactly a root. A fixed implementation must return approximately 2.0.
         *
         * Post-condition / metamorphic contract asserted below:
         * inverseCumulativeProbability(p) returns an x whose cumulativeProbability(x) is p
         * for valid probabilities in (0,1). This round-trip relation is the defining contract
         * of an inverse cumulative distribution function. A patch that merely deletes/suppresses
         * the convergence throw but returns the wrong endpoint would violate this observable API
         * relation.
         */
        NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
        try {
            double anchored = normal.inverseCumulativeProbability(0.9772498680518209);
            double anchoredRoundTrip = normal.cumulativeProbability(anchored);
            if (Math.abs(anchored - 2.0) > 1.0e-10 ||
                    Math.abs(anchoredRoundTrip - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-inverse-anchor] metamorphic violation: inverse/cdf round-trip input=0.9772498680518209 lhs=" + anchoredRoundTrip + " rhs=0.9772498680518209 inverse=" + anchored);
            }
        } catch (MathException t) {
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cn = trace[i].getClassName();
                String mn = trace[i].getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cn) && "inverseCumulativeProbability".equals(mn)) ||
                    ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cn) && "inverseCumulativeProbability".equals(mn)) ||
                    ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cn) && ("bracket".equals(mn) || "solve".equals(mn))) ||
                    ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(cn) && "value".equals(mn))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                FuzzHarness.<RuntimeException>sneakyThrow(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            throw t;
        }

        double mean = data.consumeInt(-1000000, 1000000) / 1000.0;
        double sd = (data.consumeInt(1, 1000000) / 1000.0) + 1.0e-9;
        NormalDistribution fuzzed = new NormalDistributionImpl(mean, sd);

        int steps = data.consumeInt(1, 8);
        boolean upperSide = data.consumeBoolean();
        double initial = upperSide ? mean + sd : mean - sd;
        double target = upperSide ? initial + steps : initial - steps;

        try {
            double p = fuzzed.cumulativeProbability(target);
            if (!(p > 0.0 && p < 1.0) || Double.isNaN(p) || Double.isInfinite(p)) {
                return;
            }

            double inverse = fuzzed.inverseCumulativeProbability(p);
            double pAgain = fuzzed.cumulativeProbability(inverse);

            double probabilityTolerance = 1.0e-8;
            double valueTolerance = Math.max(1.0e-7, Math.abs(sd) * 1.0e-7);
            if (Math.abs(pAgain - p) > probabilityTolerance && Math.abs(inverse - target) > valueTolerance) {
                throw new RuntimeException("[oracle:normal-inverse-roundtrip] metamorphic violation: inverse/cdf round-trip input=" + p + " lhs=" + pAgain + " rhs=" + p + " mean=" + mean + " sd=" + sd + " target=" + target + " inverse=" + inverse);
            }

            /*
             * Consistency cross-check: two identically constructed NormalDistributionImpl
             * instances must compute the same inverse for the same valid probability. This
             * compares the public helper-dependent result against a fresh recomputation through
             * the same real API, catching masked state/cached-helper inconsistencies without a
             * hand-built reference implementation.
             */
            NormalDistribution same = new NormalDistributionImpl(mean, sd);
            double inverse2 = same.inverseCumulativeProbability(p);
            double pAgain2 = same.cumulativeProbability(inverse2);
            if (Math.abs(inverse - inverse2) > valueTolerance ||
                    Math.abs(pAgain - pAgain2) > probabilityTolerance) {
                throw new RuntimeException("[oracle:normal-inverse-consistency] consistency violation: input=" + p + " first=" + inverse + " second=" + inverse2 + " firstCdf=" + pAgain + " secondCdf=" + pAgain2 + " mean=" + mean + " sd=" + sd);
            }
        } catch (MathException t) {
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cn = trace[i].getClassName();
                String mn = trace[i].getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cn) && "inverseCumulativeProbability".equals(mn)) ||
                    ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cn) && "inverseCumulativeProbability".equals(mn)) ||
                    ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cn) && ("bracket".equals(mn) || "solve".equals(mn))) ||
                    ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(cn) && "value".equals(mn))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                FuzzHarness.<RuntimeException>sneakyThrow(t);
            }
        } catch (IllegalArgumentException t) {
            return;
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneakyThrow(Throwable t) throws T {
        throw (T) t;
    }
}
```

</details>

---
## [5] ⚙️ harness-attempt · `attempt_001`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231…

---
## [6] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~40,504 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {normal-inverse-anchor, normal-inverse-consistency, normal-inverse-roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~9,115 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: this is the exact public API call from NormalDistributionTest.testMath280.
         * On the buggy build, the real NormalDistributionImpl -> AbstractContinuousDistribution
         * inverse-CDF path reaches UnivariateRealSolverUtils.bracket and throws MathException
         * when the exact root is found at a bracketing endpoint.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0, 1);
            normal.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException cleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                sneakyThrow(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        /*
         * DIFFERENT REACHABLE FUNCTION / RECEIVER: ExponentialDistributionImpl uses the
         * same AbstractContinuousDistribution.inverseCumulativeProbability implementation,
         * but reaches a different concrete getInitialDomain implementation
         * (ExponentialDistributionImpl.getInitialDomain).  For mean=m and x=m+1, the first
         * expanded upper bracket endpoint is exactly the true inverse for
         * p = cumulativeProbability(x), exercising the same endpoint-root condition through
         * a non-Normal public API.
         *
         * POST-CONDITION / METAMORPHIC ORACLE:
         * Contract of inverse cumulative probability: for a valid probability p, the returned
         * quantile x must satisfy CDF(x) ~= p.  A patch that merely suppresses the endpoint
         * ConvergenceException or returns a wrong endpoint without preserving inverse-CDF
         * semantics violates this round-trip relation.  Both sides are computed with real
         * library calls on the same real distribution object.
         */
        double mean = 0.1 + (data.consumeInt(0, 100000) / 1000.0);
        double targetX = mean + 1.0;
        ExponentialDistribution exponential = new ExponentialDistributionImpl(mean);

        double p;
        try {
            p = exponential.cumulativeProbability(targetX);
        } catch (IllegalArgumentException cleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                sneakyThrow(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        if (!(p > 0.0 && p < 1.0) || Double.isNaN(p) || Double.isInfinite(p)) {
            return;
        }

        try {
            double inverse = exponential.inverseCumulativeProbability(p);
            double roundTrip = exponential.cumulativeProbability(inverse);
            double tolerance = 1.0e-7 + 1.0e-7 * Math.abs(p);
            if (Math.abs(roundTrip - p) > tolerance) {
                throw new RuntimeException("[oracle:exponential-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) != p"
                        + " mean=" + mean
                        + " targetX=" + targetX
                        + " p=" + p
                        + " inverse=" + inverse
                        + " roundTrip=" + roundTrip);
            }
        } catch (IllegalArgumentException cleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                sneakyThrow(t);
            }
            return;
        } catch (RuntimeException t) {
            if (t.getMessage() != null && t.getMessage().startsWith("[oracle:exponential-inverse-roundtrip]")) {
                throw t;
            }
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        /*
         * Additional exploration around the same valid-by-construction property:
         * choose a small positive integer offset k and set p = CDF(mean + k).  For k=1 this
         * recreates the endpoint root exactly; nearby k values still exercise the real
         * bracketing, value, and solve path of the Exponential distribution.
         */
        int k = data.consumeInt(1, 8);
        double x = mean + k;
        try {
            double q = exponential.cumulativeProbability(x);
            if (!(q > 0.0 && q < 1.0) || Double.isNaN(q) || Double.isInfinite(q)) {
                return;
            }
            double inv = exponential.inverseCumulativeProbability(q);
            double cdfAgain = exponential.cumulativeProbability(inv);
            double tolerance = 1.0e-6 + 1.0e-6 * Math.abs(q);
            if (Math.abs(cdfAgain - q) > tolerance) {
                throw new RuntimeException("[oracle:exponential-offset-roundtrip] metamorphic violation: CDF(inverseCDF(q)) != q"
                        + " mean=" + mean
                        + " k=" + k
                        + " x=" + x
                        + " q=" + q
                        + " inverse=" + inv
                        + " cdfAgain=" + cdfAgain);
            }
        } catch (IllegalArgumentException cleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                sneakyThrow(t);
            }
        } catch (RuntimeException t) {
            if (t.getMessage() != null && t.getMessage().startsWith("[oracle:exponential-offset-roundtrip]")) {
                throw t;
            }
            if (isRootCause(t)) {
                throw t;
            }
        }
    }

    private static boolean isRootCause(Throwable t) {
        boolean groundTruthFamily = t instanceof org.apache.commons.math.MathException
                || t instanceof org.apache.commons.math.ConvergenceException;
        if (!groundTruthFamily) {
            Throwable cause = t.getCause();
            while (cause != null) {
                if (cause instanceof org.apache.commons.math.MathException
                        || cause instanceof org.apache.commons.math.ConvergenceException) {
                    groundTruthFamily = true;
                    break;
                }
                cause = cause.getCause();
            }
        }
        if (!groundTruthFamily) {
            return false;
        }

        Throwable cur = t;
        while (cur != null) {
            for (StackTraceElement frame : cur.getStackTrace()) {
                String cls = frame.getClassName();
                String method = frame.getMethodName();
                if (cls.equals("org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && method.equals("inverseCumulativeProbability")) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.distribution.NormalDistributionImpl")
                        && method.equals("inverseCumulativeProbability")) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.distribution.ExponentialDistributionImpl")
                        && (method.equals("inverseCumulativeProbability") || method.equals("getInitialDomain"))) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils")
                        && (method.equals("bracket") || method.equals("solve"))) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.analysis.UnivariateRealFunction")
                        && method.equals("value")) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.distribution.AbstractIntegerDistribution")
                        && method.equals("cumulativeProbability")) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.MathException")
                        && method.equals("<init>")) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.ConvergenceException")
                        && method.equals("<init>")) {
                    return true;
                }
                if (cls.equals("org.apache.commons.math.MathRuntimeException")
                        && (method.equals("createIllegalArgumentException") || method.equals("buildMessage"))) {
                    return true;
                }
            }
            cur = cur.getCause();
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneakyThrow(Throwable t) throws T {
        throw (T) t;
    }
}
```

</details>

---
## [7] ⚙️ harness-attempt · `attempt_002`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231…

---
## [8] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~40,565 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {exponential-inverse-roundtrip, exponential-offset-roundtrip, normal-inverse-anchor, normal-inverse-consistency, normal-inverse-roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~6,278 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor for the reported Math_85 failure: Normal(0,1).inverseCumulativeProbability
         * must return the 97.72498680518209% quantile, approximately 2.0.  A patch that merely
         * suppresses the ConvergenceException/MathException but returns the wrong quantile is still
         * incorrect, so this also checks the observable result when the call succeeds.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double result = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(result - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-value] metamorphic violation: expected reported Math_85 quantile input=0.9772498680518209 lhs=" + result + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                sneakyThrow(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Contract/metamorphic check outside the already-covered normal/exponential families:
         * for a continuous distribution, inverseCumulativeProbability(p) is the x such that
         * cumulativeProbability(x) == p.  Both sides are obtained through real library calls on
         * ChiSquaredDistributionImpl, which drives the same AbstractContinuousDistribution helper
         * path (domain bounds, bracketing, function.value, solve).  This catches a throw-deleting
         * or overfitted patch that masks the top-level Normal crash while leaving the helper's
         * inverse/CDF consistency wrong for another real receiver.
         */
        double df = 0.25 + (data.consumeInt(0, 40000) / 400.0);
        double p;
        if (data.consumeBoolean()) {
            int millionths = data.consumeInt(1, 999999);
            p = millionths / 1000000.0;
        } else {
            double center = data.consumeBoolean() ? 0.5 : 0.9772498680518209;
            double delta = data.consumeInt(-10000, 10000) / 10000000.0;
            p = clampProbability(center + delta);
        }

        try {
            ChiSquaredDistribution chi = new ChiSquaredDistributionImpl(df);
            double x = chi.inverseCumulativeProbability(p);
            double back = chi.cumulativeProbability(x);
            double tolerance = 5.0e-6 + 5.0e-6 * Math.max(1.0, Math.abs(p));
            if (!(Math.abs(back - p) <= tolerance)) {
                throw new RuntimeException("[oracle:chisquare-inverse-cdf] metamorphic violation: cumulativeProbability(inverseCumulativeProbability(p)) input=df=" + df + ",p=" + p + " lhs=" + back + " rhs=" + p);
            }

            ChiSquaredDistribution chi2 = new ChiSquaredDistributionImpl(df);
            double x2 = chi2.inverseCumulativeProbability(p);
            double scale = Math.max(1.0, Math.max(Math.abs(x), Math.abs(x2)));
            if (!(Math.abs(x - x2) <= 1.0e-9 * scale)) {
                throw new RuntimeException("[oracle:chisquare-fresh-object] consistency violation: identical ChiSquaredDistributionImpl instances disagree input=df=" + df + ",p=" + p + " lhs=" + x + " rhs=" + x2);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                sneakyThrow(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }
    }

    private static double clampProbability(double p) {
        if (p <= 1.0e-9) {
            return 1.0e-9;
        }
        if (p >= 1.0 - 1.0e-9) {
            return 1.0 - 1.0e-9;
        }
        return p;
    }

    private static boolean isOracle(RuntimeException t) {
        String message = t.getMessage();
        return message != null && message.startsWith("[oracle:");
    }

    private static boolean isRootCause(Throwable t) {
        if (!(t instanceof org.apache.commons.math.MathException)) {
            return false;
        }
        for (StackTraceElement frame : t.getStackTrace()) {
            String cls = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.ChiSquaredDistributionImpl".equals(cls)
                    && ("getDomainLowerBound".equals(method)
                        || "getDomainUpperBound".equals(method)
                        || "getInitialDomain".equals(method)
                        || "inverseCumulativeProbability".equals(method)))
                || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                    && ("bracket".equals(method) || "solve".equals(method)))
                || ("org.apache.commons.math.MathException".equals(cls) && "<init>".equals(method))
                || ("org.apache.commons.math.ConvergenceException".equals(cls) && "<init>".equals(method))
                || ("org.apache.commons.math.MathRuntimeException".equals(cls)
                    && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method)))) {
                return true;
            }
        }
        Throwable cause = t.getCause();
        return cause != null && cause != t && isRootCause(cause);
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneakyThrow(Throwable t) throws T {
        throw (T) t;
    }
}
```

</details>

---
## [9] ⚙️ harness-attempt · `attempt_003`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231…

---
## [10] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~40,633 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {chisquare-fresh-object, chisquare-inverse-cdf, exponential-inverse-roundtrip, exponential-offset-roundtrip, normal-anchor-value, normal-inverse-anchor, normal-inverse-consistency, normal-inverse-roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~7,391 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor for the reported failure: NormalDistributionImpl(0,1)
         * inverseCumulativeProbability(0.9772498680518209) is contractually
         * expected to return approximately 2.0.  A patch that merely suppresses
         * the ConvergenceException/MathException but returns the wrong quantile
         * violates the inverse-CDF post-condition checked below.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0, 1);
            double result = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(result - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-quantile-value] metamorphic violation: inverse CDF of documented anchor input must be 2.0 input=0.9772498680518209 lhs=" + result + " rhs=2.0");
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Different reachable-function / receiver-family exploration:
         * CauchyDistributionImpl uses the same AbstractContinuousDistribution
         * inverse-CDF bracketing path.  For any valid Cauchy distribution and any
         * moderate x, the distribution contract gives the round-trip invariant
         * inverseCumulativeProbability(cumulativeProbability(x)) == x, up to
         * numerical tolerance.  This probes getDomainLowerBound,
         * getDomainUpperBound, getInitialDomain, UnivariateRealFunction.value,
         * bracket, and solve through real public APIs without custom subclasses.
         */
        double median = boundedDoubleFromInt(data.consumeInt(-1000000, 1000000), 1000.0);
        double scale = 0.001 + Math.abs(boundedDoubleFromInt(data.consumeInt(-1000000, 1000000), 1000.0));
        int multiple = data.consumeInt(-16, 16);
        if (multiple == 0) {
            multiple = data.consumeBoolean() ? 1 : -1;
        }
        double x = median + multiple * scale;

        try {
            CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
            double p = cauchy.cumulativeProbability(x);
            if (!(p > 0.0 && p < 1.0)) {
                return;
            }
            double inv = cauchy.inverseCumulativeProbability(p);
            double tolerance = 1.0e-8 * Math.max(1.0, Math.abs(x));
            if (Math.abs(inv - x) > tolerance) {
                throw new RuntimeException("[oracle:cauchy-inverse-roundtrip] metamorphic violation: inverseCumulativeProbability(cumulativeProbability(x)) must recover x input=" + x + " p=" + p + " lhs=" + inv + " rhs=" + x);
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Exact endpoint-shaped Cauchy seed derived from the same root cause as
         * the Normal anchor but on a different public distribution class:
         * with median 0 and scale 1, p = CDF(2) makes the first right bracket
         * endpoint equal the true root.  Correct bracketing must accept that
         * endpoint and the inverse-CDF round trip must recover 2.
         */
        try {
            CauchyDistribution cauchy = new CauchyDistributionImpl(0.0, 1.0);
            double x = 2.0;
            double p = cauchy.cumulativeProbability(x);
            double inv = cauchy.inverseCumulativeProbability(p);
            if (Math.abs(inv - x) > 1.0e-10) {
                throw new RuntimeException("[oracle:cauchy-endpoint-bracket-roundtrip] metamorphic violation: endpoint bracket root must be accepted input=" + x + " p=" + p + " lhs=" + inv + " rhs=" + x);
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
        }
    }

    private static double boundedDoubleFromInt(int value, double divisor) {
        return ((double) value) / divisor;
    }

    private static boolean isOracle(RuntimeException t) {
        String message = t.getMessage();
        return message != null && message.startsWith("[oracle:");
    }

    private static boolean isRootCause(org.apache.commons.math.MathException t) {
        for (StackTraceElement frame : t.getStackTrace()) {
            String cls = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.CauchyDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                    && ("bracket".equals(method) || "solve".equals(method)))
                || ("org.apache.commons.math.distribution.AbstractIntegerDistribution".equals(cls)
                    && "cumulativeProbability".equals(method))
                || ("org.apache.commons.math.MathException".equals(cls)
                    && "<init>".equals(method))
                || ("org.apache.commons.math.ConvergenceException".equals(cls)
                    && "<init>".equals(method))
                || ("org.apache.commons.math.MathRuntimeException".equals(cls)
                    && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method)))) {
                return true;
            }
        }
        Throwable cause = t.getCause();
        while (cause != null) {
            if (cause instanceof org.apache.commons.math.ConvergenceException) {
                for (StackTraceElement frame : cause.getStackTrace()) {
                    String cls = frame.getClassName();
                    String method = frame.getMethodName();
                    if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                            && "bracket".equals(method)) {
                        return true;
                    }
                }
            }
            cause = cause.getCause();
        }
        return false;
    }
}
```

</details>

---
## [11] ⚙️ harness-attempt
**output:** **REJECTED**
- reason: That did not compile. javac reported:

---
## [12] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (4 message(s), ~8,601 chars, 2 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
- *[user] message: identical to step [10] — not reprinted*
**[assistant]**
```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor for the reported failure: NormalDistributionImpl(0,1)
         * inverseCumulativeProbability(0.9772498680518209) is contractually
         * expected to return approximately 2.0.  A patch that merely suppresses
         * the ConvergenceException/MathException but returns the wrong quantile
         * violates the inverse-CDF post-condition checked below.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0, 1);
            double result = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(result - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-quantile-value] metamorphic violation: inverse CDF of documented anchor input must be 2.0 input=0.9772498680518209 lhs=" + result + " rhs=2.0");
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Different reachable-function / receiver-family exploration:
         * CauchyDistributionImpl uses the same AbstractContinuousDistribution
         * inverse-CDF bracketing path.  For any valid Cauchy distribution and any
         * moderate x, the distribution contract gives the round-trip invariant
         * inverseCumulativeProbability(cumulativeProbability(x)) == x, up to
         * numerical tolerance.  This probes getDomainLowerBound,
         * getDomainUpperBound, getInitialDomain, UnivariateRealFunction.value,
         * bracket, and solve through real public APIs without custom subclasses.
         */
        double median = boundedDoubleFromInt(data.consumeInt(-1000000, 1000000), 1000.0);
        double scale = 0.001 + Math.abs(boundedDoubleFromInt(data.consumeInt(-1000000, 1000000), 1000.0));
        int multiple = data.consumeInt(-16, 16);
        if (multiple == 0) {
            multiple = data.consumeBoolean() ? 1 : -1;
        }
        double x = median + multiple * scale;

        try {
            CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
            double p = cauchy.cumulativeProbability(x);
            if (!(p > 0.0 && p < 1.0)) {
                return;
            }
            double inv = cauchy.inverseCumulativeProbability(p);
            double tolerance = 1.0e-8 * Math.max(1.0, Math.abs(x));
            if (Math.abs(inv - x) > tolerance) {
                throw new RuntimeException("[oracle:cauchy-inverse-roundtrip] metamorphic violation: inverseCumulativeProbability(cumulativeProbability(x)) must recover x input=" + x + " p=" + p + " lhs=" + inv + " rhs=" + x);
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Exact endpoint-shaped Cauchy seed derived from the same root cause as
         * the Normal anchor but on a different public distribution class:
         * with median 0 and scale 1, p = CDF(2) makes the first right bracket
         * endpoint equal the true root.  Correct bracketing must accept that
         * endpoint and the inverse-CDF round trip must recover 2.
         */
        try {
            CauchyDistribution cauchy = new CauchyDistributionImpl(0.0, 1.0);
            double x = 2.0;
            double p = cauchy.cumulativeProbability(x);
            double inv = cauchy.inverseCumulativeProbability(p);
            if (Math.abs(inv - x) > 1.0e-10) {
                throw new RuntimeException("[oracle:cauchy-endpoint-bracket-roundtrip] metamorphic violation: endpoint bracket root must be accepted input=" + x + " p=" + p + " lhs=" + inv + " rhs=" + x);
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
        }
    }

    private static double boundedDoubleFromInt(int value, double divisor) {
        return ((double) value) / divisor;
    }

    private static boolean isOracle(RuntimeException t) {
        String message = t.getMessage();
        return message != null && message.startsWith("[oracle:");
    }

    private static boolean isRootCause(org.apache.commons.math.MathException t) {
        for (StackTraceElement frame : t.getStackTrace()) {
            String cls = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.CauchyDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                    && ("bracket".equals(method) || "solve".equals(method)))
                || ("org.apache.commons.math.distribution.AbstractIntegerDistribution".equals(cls)
                    && "cumulativeProbability".equals(method))
                || ("org.apache.commons.math.MathException".equals(cls)
                    && "<init>".equals(method))
                || ("org.apache.commons.math.ConvergenceException".equals(cls)
                    && "<init>".equals(method))
                || ("org.apache.commons.math.MathRuntimeException".equals(cls)
                    && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method)))) {
                return true;
            }
        }
        Throwable cause = t.getCause();
        while (cause != null) {
            if (cause instanceof org.apache.commons.math.ConvergenceException) {
                for (StackTraceElement frame : cause.getStackTrace()) {
                    String cls = frame.getClassName();
                    String method = frame.getMethodName();
                    if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                            && "bracket".equals(method)) {
                        return true;
                    }
                }
            }
            cause = cause.getCause();
        }
        return false;
    }
}
```
**[user]**
```
That did not compile. javac reported:
/dev/shm/k.yamaguchi/d4j-77355/checkouts/Math_85_buggy/fuzz/attempt_004/FuzzHarness.java:86: error: variable x is already defined in method fuzzerTestOneInput(FuzzedDataProvider)
            double x = 2.0;
                   ^
1 error


Return the full corrected FuzzHarness.java. Rules:
- Raw Java source only. No markdown fences. No prose. No explanations. The file starts with a comment or package statement and ends with a closing brace.
- Public class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Use only the FuzzedDataProvider methods listed in the original instructions. Do NOT invent methods like getInt(), consumeDouble(), getRemainingSize(), or consumeIntInRange() — they do not exist.
- Do NOT use classes or methods that are not on the project classpath. If javac says 'cannot find symbol', remove that import and use only classes visible in the source_imports block or java.* / java.awt.*.
```

</details>
<details open><summary>▸ Output (~7,467 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor for the reported failure: NormalDistributionImpl(0,1)
         * inverseCumulativeProbability(0.9772498680518209) is contractually
         * expected to return approximately 2.0. A patch that merely suppresses
         * the ConvergenceException/MathException but returns the wrong quantile
         * violates the inverse-CDF post-condition checked below.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0, 1);
            double result = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(result - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-quantile-value] metamorphic violation: inverse CDF of documented anchor input must be 2.0 input=0.9772498680518209 lhs=" + result + " rhs=2.0");
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Different reachable-function / receiver-family exploration:
         * CauchyDistributionImpl uses the same AbstractContinuousDistribution
         * inverse-CDF bracketing path. For any valid Cauchy distribution and any
         * moderate x, the distribution contract gives the round-trip invariant
         * inverseCumulativeProbability(cumulativeProbability(x)) == x, up to
         * numerical tolerance. This probes getDomainLowerBound,
         * getDomainUpperBound, getInitialDomain, UnivariateRealFunction.value,
         * bracket, and solve through real public APIs without custom subclasses.
         */
        double median = boundedDoubleFromInt(data.consumeInt(-1000000, 1000000), 1000.0);
        double scale = 0.001 + Math.abs(boundedDoubleFromInt(data.consumeInt(-1000000, 1000000), 1000.0));
        int multiple = data.consumeInt(-16, 16);
        if (multiple == 0) {
            multiple = data.consumeBoolean() ? 1 : -1;
        }
        double fuzzX = median + multiple * scale;

        try {
            CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
            double p = cauchy.cumulativeProbability(fuzzX);
            if (!(p > 0.0 && p < 1.0)) {
                return;
            }
            double inv = cauchy.inverseCumulativeProbability(p);
            double tolerance = 1.0e-8 * Math.max(1.0, Math.abs(fuzzX));
            if (Math.abs(inv - fuzzX) > tolerance) {
                throw new RuntimeException("[oracle:cauchy-inverse-roundtrip] metamorphic violation: inverseCumulativeProbability(cumulativeProbability(x)) must recover x input=" + fuzzX + " p=" + p + " lhs=" + inv + " rhs=" + fuzzX);
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
            return;
        }

        /*
         * Exact endpoint-shaped Cauchy seed derived from the same root cause as
         * the Normal anchor but on a different public distribution class:
         * with median 0 and scale 1, p = CDF(2) makes the first right bracket
         * endpoint equal the true root. Correct bracketing must accept that
         * endpoint and the inverse-CDF round trip must recover 2.
         */
        try {
            CauchyDistribution cauchySeed = new CauchyDistributionImpl(0.0, 1.0);
            double seedX = 2.0;
            double seedP = cauchySeed.cumulativeProbability(seedX);
            double seedInv = cauchySeed.inverseCumulativeProbability(seedP);
            if (Math.abs(seedInv - seedX) > 1.0e-10) {
                throw new RuntimeException("[oracle:cauchy-endpoint-bracket-roundtrip] metamorphic violation: endpoint bracket root must be accepted input=" + seedX + " p=" + seedP + " lhs=" + seedInv + " rhs=" + seedX);
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
        } catch (RuntimeException t) {
            if (isOracle(t)) {
                throw t;
            }
        }
    }

    private static double boundedDoubleFromInt(int value, double divisor) {
        return ((double) value) / divisor;
    }

    private static boolean isOracle(RuntimeException t) {
        String message = t.getMessage();
        return message != null && message.startsWith("[oracle:");
    }

    private static boolean isRootCause(org.apache.commons.math.MathException t) {
        for (StackTraceElement frame : t.getStackTrace()) {
            String cls = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.distribution.CauchyDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method))
                || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                    && ("bracket".equals(method) || "solve".equals(method)))
                || ("org.apache.commons.math.distribution.AbstractIntegerDistribution".equals(cls)
                    && "cumulativeProbability".equals(method))
                || ("org.apache.commons.math.MathException".equals(cls)
                    && "<init>".equals(method))
                || ("org.apache.commons.math.ConvergenceException".equals(cls)
                    && "<init>".equals(method))
                || ("org.apache.commons.math.MathRuntimeException".equals(cls)
                    && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method)))) {
                return true;
            }
        }
        Throwable cause = t.getCause();
        while (cause != null) {
            if (cause instanceof org.apache.commons.math.ConvergenceException) {
                for (StackTraceElement frame : cause.getStackTrace()) {
                    String cls = frame.getClassName();
                    String method = frame.getMethodName();
                    if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                            && "bracket".equals(method)) {
                        return true;
                    }
                }
            }
            cause = cause.getCause();
        }
        return false;
    }
}
```

</details>

---
## [13] ⚙️ harness-attempt · `attempt_005`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [14] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~40,917 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {cauchy-endpoint-bracket-roundtrip, cauchy-inverse-roundtrip, chisquare-fresh-object, chisquare-inverse-cdf, exponential-inverse-roundtrip, exponential-offset-roundtrip, normal-anchor-quantile-value, normal-anchor-value, normal-inverse-anchor, normal-inverse-consistency, normal-inverse-roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): org.apache.commons.math.MathException@org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability; java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~7,677 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor: the regression test's public entry point is NormalDistribution.inverseCumulativeProbability.
         * On the buggy build this valid probability reaches AbstractContinuousDistribution.inverseCumulativeProbability,
         * then UnivariateRealSolverUtils.bracket, where an exact zero at a bracket endpoint is treated as failure.
         */
        NormalDistribution anchor = new NormalDistributionImpl(0.0, 1.0);
        try {
            double r = anchor.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(r - 2.0) > 1.0e-10) {
                throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow(
                    "[oracle:normal-anchor-cdf-constructed] inverse CDF failed documented quantile: p=0.9772498680518209 result=" + r + " expected=2.0");
            }
        } catch (org.apache.commons.math.MathException e) {
            boolean inScope = false;
            for (StackTraceElement ste : e.getStackTrace()) {
                String c = ste.getClassName();
                String m = ste.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(c) && "inverseCumulativeProbability".equals(m))
                    || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(c) && "inverseCumulativeProbability".equals(m))
                    || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(c) && ("bracket".equals(m) || "solve".equals(m)))
                    || ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(c) && ("value".equals(m) || "<init>".equals(m)))
                    || ("org.apache.commons.math.ConvergenceException".equals(c) && "<init>".equals(m))
                    || ("org.apache.commons.math.MathException".equals(c) && "<init>".equals(m))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                throw new RuntimeException(e);
            }
            return;
        } catch (IllegalArgumentException e) {
            return;
        } catch (RuntimeException e) {
            throw e;
        }

        /*
         * Explore the same root-cause property with valid-by-construction inputs:
         * build p from the real NormalDistribution CDF at an integer abscissa.  For a continuous
         * distribution, inverseCumulativeProbability(cumulativeProbability(x)) must recover x
         * within numerical tolerance for these non-tail, non-degenerate standard-normal points.
         * This reaches the same real inverse/bracket/solve path without custom implementations.
         */
        int z = data.consumeInt(-6, 6);
        NormalDistribution standard = new NormalDistributionImpl(0.0, 1.0);
        try {
            double p = standard.cumulativeProbability((double) z);
            if (p > 1.0e-12 && p < 1.0 - 1.0e-12) {
                double inv = standard.inverseCumulativeProbability(p);
                if (Math.abs(inv - z) > 1.0e-7) {
                    throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow(
                        "[oracle:normal-cdf-built-quantile] inverse(cdf(x)) mismatch: x=" + z + " p=" + p + " inverse=" + inv);
                }
            }
        } catch (org.apache.commons.math.MathException e) {
            boolean inScope = false;
            for (StackTraceElement ste : e.getStackTrace()) {
                String c = ste.getClassName();
                String m = ste.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(c) && "inverseCumulativeProbability".equals(m))
                    || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(c) && "inverseCumulativeProbability".equals(m))
                    || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(c) && ("bracket".equals(m) || "solve".equals(m)))
                    || ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(c) && ("value".equals(m) || "<init>".equals(m)))
                    || ("org.apache.commons.math.ConvergenceException".equals(c) && "<init>".equals(m))
                    || ("org.apache.commons.math.MathException".equals(c) && "<init>".equals(m))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                throw new RuntimeException(e);
            }
            return;
        } catch (IllegalArgumentException e) {
            return;
        }

        /*
         * Independent consistency cross-check, strategy (b):
         * NormalDistribution's documented parameters are mean and standard deviation.  For any
         * correct normal distribution, symmetry about the mean requires
         *   inverseCDF(p) + inverseCDF(1-p) == 2 * mean.
         * This compares two real library computations of related quantities; a patch that merely
         * suppresses the endpoint-bracket throw but leaves inverse results inconsistent is caught.
         */
        double mean = data.consumeInt(-1000, 1000) / 10.0;
        double sd = data.consumeInt(1, 10000) / 100.0;
        int ppm = data.consumeInt(1, 999999);
        double p = ppm / 1000000.0;
        NormalDistribution varied = new NormalDistributionImpl(mean, sd);
        try {
            double left = varied.inverseCumulativeProbability(p);
            double right = varied.inverseCumulativeProbability(1.0 - p);
            double lhs = left + right;
            double rhs = 2.0 * mean;
            double tol = 1.0e-7 * Math.max(1.0, Math.abs(mean) + sd);
            if (Math.abs(lhs - rhs) > tol) {
                throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow(
                    "[oracle:normal-quantile-symmetry] metamorphic violation: inverse(p)+inverse(1-p)=2*mean"
                    + " mean=" + mean + " sd=" + sd + " p=" + p + " left=" + left + " right=" + right
                    + " lhs=" + lhs + " rhs=" + rhs + " tol=" + tol);
            }
        } catch (org.apache.commons.math.MathException e) {
            boolean inScope = false;
            for (StackTraceElement ste : e.getStackTrace()) {
                String c = ste.getClassName();
                String m = ste.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(c) && "inverseCumulativeProbability".equals(m))
                    || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(c) && "inverseCumulativeProbability".equals(m))
                    || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(c) && ("bracket".equals(m) || "solve".equals(m)))
                    || ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(c) && ("value".equals(m) || "<init>".equals(m)))
                    || ("org.apache.commons.math.ConvergenceException".equals(c) && "<init>".equals(m))
                    || ("org.apache.commons.math.MathException".equals(c) && "<init>".equals(m))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                throw new RuntimeException(e);
            }
        } catch (IllegalArgumentException e) {
            return;
        }
    }
}
```

</details>

---
## [15] ⚙️ harness-attempt · `attempt_006`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [16] ⚙️ corpus-seed · `attempt_001`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [17] ⚙️ corpus-seed · `attempt_002`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [18] ⚙️ corpus-seed · `attempt_003`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [19] ⚙️ corpus-seed · `attempt_005`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [20] ⚙️ corpus-seed · `attempt_006`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [21] ⚙️ patched-fuzz · `attempt_001`
**output:** **quiet on patched build (no overfit signal)**

---
## [22] ⚙️ patched-fuzz · `attempt_002`
**output:** **quiet on patched build (no overfit signal)**

---
## [23] ⚙️ patched-fuzz · `attempt_003`
**output:** **FIRED — [oracle:chisquare-inverse-cdf] metamorphic violation: cumulativeProbability(inverseCumulativeProbability(p)) input=df=0.2725,p=2.55E-4 lhs=9.49414870012372E-45 rhs=2.55E-4**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77355/checkouts/Math_85_buggy/fuzz/attempt_003/crashes/crash-4d52dc83d58ee4395f47b88354f8eac7beb8587d

---
## [24] ⚙️ patched-fuzz · `attempt_005`
**output:** **quiet on patched build (no overfit signal)**

---
## [25] ⚙️ patched-fuzz · `attempt_006`
**output:** **FIRED — [oracle:normal-cdf-built-quantile] inverse(cdf(x)) mismatch: x=-1 p=0.15865525393145702 inverse=-1.0000002290142127**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77355/checkouts/Math_85_buggy/fuzz/attempt_006/crashes/crash-336b38d39d5d60eaa00aea61b3a9a35aeb4076ba
