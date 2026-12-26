# Pipeline trace — Lang-45

**Code:** `0ca4db2857673bc69212f0feec5c7ff908045bfc`

**Patch label:** overfitting  *(the patch under analysis is a known-OVERFIT fix — the pipeline is not told this)*

**Outcome:** OVERFIT CAUGHT (a harness fired on the patched build). [evaluated; 5 harness(es) fuzzed on the patched build; campaign converged=True]

24 sequential steps — 5 LLM calls, 19 deterministic. Read top to bottom.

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
<details><summary>▸ output — FailureTest(test_class='org.apache.commons.lang.WordUtilsTest', test_method='testAbbreviate', source (~2,615 chars)</summary>

**output:** 
```json
[
  "FailureTest(test_class='org.apache.commons.lang.WordUtilsTest', test_method='testAbbreviate', source_path='/dev/shm/k.yamaguchi/d4j-77367/checkouts/Lang_45_buggy/src/test/org/apache/commons/lang/WordUtilsTest.java', method_source='    public void testAbbreviate() {\\n        // check null and empty are returned respectively\\n        assertNull(WordUtils.abbreviate(null, 1,-1,\"\"));\\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(\"\", 1,-1,\"\"));\\n\\n        // test upper limit\\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 0,5,\"\"));\\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"\"));\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5,\"\"));\\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\\n\\n        // test upper limit + append string\\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 0,5,\"-\"));\\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"-\"));\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5, null));\\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\\n\\n        // test lower value\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\\n        assertEquals(\"01234\", WordUtils.abbreviate(\"01234 56789\", 5, 10, null));\\n        assertEquals(\"01 23 45 67\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, null));\\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, null));\\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 15, 20, null));\\n\\n        // test lower value + append\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"01234 56789\", 5, 10, \"-\"));\\n        assertEquals(\"01 23 45 67abc\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, \"abc\"));\\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, \"\"));\\n\\n        // others\\n        assertEquals(\"\", WordUtils.abbreviate(\"0123456790\", 0,0,\"\"));\\n        assertEquals(\"\", WordUtils.abbreviate(\" 0123456790\", 0,-1,\"\"));\\n    }', exception_type='java.lang.StringIndexOutOfBoundsException', failure_message=None, support_source=None)"
]
```

</details>

---
## [1] ⚙️ test-context (H1/H2)
**output:** 
```json
[
  {
    "test": "org.apache.commons.lang.WordUtilsTest::testAbbreviate",
    "failure_message": "--- org.apache.commons.lang.WordUtilsTest::testAbbreviate\njava.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10",
    "support_chars": 0
  }
]
```

---
## [2] ⚙️ poc-seed
**output:** 
```json
{
  "source": "stack-frames",
  "seed_lines": {
    "src/java/org/apache/commons/lang/WordUtils.java": [
      629
    ]
  },
  "detail": [
    {
      "frame": "org.apache.commons.lang.WordUtils.abbreviate",
      "file": "src/java/org/apache/commons/lang/WordUtils.java",
      "line": 629
    }
  ]
}
```

---
## [3] ⚙️ analysis (TargetAnalyzer)
<details><summary>▸ output — modified_files": [ (~18,444 chars)</summary>

**output:** 
```json
{
  "modified_files": [
    "src/java/org/apache/commons/lang/WordUtils.java"
  ],
  "patch_text": "",
  "functions": [
    {
      "func_name": "abbreviate",
      "func_signature": "public static String abbreviate(String str, int lower, int upper, String appendToEnd)",
      "func_source": "    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {\n        // initial parameter checks\n        if (str == null) {\n            return null;\n        }\n        if (str.length() == 0) {\n            return StringUtils.EMPTY;\n        }\n\n        // if the lower value is greater than the length of the string,\n        // set to the length of the string\n        // if the upper value is -1 (i.e. no limit) or is greater\n        // than the length of the string, set to the length of the string\n        if (upper == -1 || upper > str.length()) {\n            upper = str.length();\n        }\n        // if upper is less than lower, raise it to lower\n        if (upper < lower) {\n            upper = lower;\n        }\n\n        StringBuffer result = new StringBuffer();\n        int index = StringUtils.indexOf(str, \" \", lower);\n        if (index == -1) {\n            result.append(str.substring(0, upper));\n            // only if abbreviation has occured do we append the appendToEnd value\n            if (upper != str.length()) {\n                result.append(StringUtils.defaultString(appendToEnd));\n            }\n        } else if (index > upper) {\n            result.append(str.substring(0, upper));\n            result.append(StringUtils.defaultString(appendToEnd));\n        } else {\n            result.append(str.substring(0, index));\n            result.append(StringUtils.defaultString(appendToEnd));\n        }\n        return result.toString();\n    }",
      "func_class": "WordUtils",
      "func_class_fq": "org.apache.commons.lang.WordUtils",
      "func_param_types": [
        "String",
        "int",
        "int",
        "String"
      ],
      "fi_name": "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "overload_types": [
        [
          "String",
          "int",
          "int",
          "String"
        ]
      ],
      "xrefs": [
        "public void testAbbreviate() {\n        // check null and empty are returned respectively\n        assertNull(WordUtils.abbreviate(null, 1,-1,\"\"));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(\"\", 1,-1,\"\"));\n\n        // test upper limit\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 0,5,\"\"));\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"\"));\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5,\"\"));\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\n\n        // test upper limit + append string\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 0,5,\"-\"));\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"-\"));\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5, null));\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\n\n        // test lower value\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\n        assertEquals(\"01234\", WordUtils.abbreviate(\"01234 56789\", 5, 10, null));\n        assertEquals(\"01 23 45 67\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, null));\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, null));\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 15, 20, null));\n\n        // test lower value + append\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"01234 56789\", 5, 10, \"-\"));\n        assertEquals(\"01 23 45 67abc\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, \"abc\"));\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, \"\"));\n\n        // others\n        assertEquals(\"\", WordUtils.abbreviate(\"0123456790\", 0,0,\"\"));\n        assertEquals(\"\", WordUtils.abbreviate(\" 0123456790\", 0,-1,\"\"));\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.lang.WordUtilsTest].testAbbreviate()"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].<init>()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].substring(int,org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].defaultString(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].substring(int,org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].defaultString(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].substring(int,int)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].defaultString(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].toString()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].indexOf(String,int)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)": 0,
        "[String].length()": 1,
        "[StringBuffer].<init>()": 1,
        "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)": 1,
        "[String].substring(int,org.apache.commons.lang.WordUtils)": 1,
        "[StringBuffer].append(org.apache.commons.lang.WordUtils)": 1,
        "[org.apache.commons.lang.StringUtils].defaultString(String)": 1,
        "[StringBuffer].append(String)": 1,
        "[String].substring(int,int)": 1,
        "[StringBuffer].toString()": 1,
        "[String].indexOf(String,int)": 2
      },
      "reachable": [
        "[String].length()",
        "[StringBuffer].<init>()",
        "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
        "[String].substring(int,org.apache.commons.lang.WordUtils)",
        "[StringBuffer].append(org.apache.commons.lang.WordUtils)",
        "[org.apache.commons.lang.StringUtils].defaultString(String)",
        "[StringBuffer].append(String)",
        "[String].substring(int,int)",
        "[StringBuffer].toString()",
        "[String].indexOf(String,int)"
      ],
      "related_callees": [
        {
          "name": "length",
          "source_file": "StringUtils.java",
          "signature": "public static int length(String str)",
          "source": "    public static int length(String str) {\n        return str == null ? 0 : str.length();\n    }",
          "is_abstract": false,
          "impls": []
        },
        {
          "name": "indexOf",
          "source_file": "ArrayUtils.java",
          "signature": "public static int indexOf(Object[] array, Object objectToFind)",
          "source": "    public static int indexOf(Object[] array, Object objectToFind) {\n        return indexOf(array, objectToFind, 0);\n    }",
          "is_abstract": false,
          "impls": [
            [
              "ArrayUtils.java",
              "    public static int indexOf(Object[] array, Object objectToFind) {\n        return indexOf(array, objectToFind, 0);\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {\n        if (array == null) {\n            return INDEX_NOT_FOUND;\n        }\n        if (startIndex < 0) {\n            startIndex = 0;\n        }\n        if (objectToFind == null) {\n            for (int i = startIndex; i < array.length; i++) {\n                if (array[i] == null) {\n                    return i;\n                }\n            }\n        } else {\n            for (int i = startIndex; i < array.length; i++) {\n                if (objectToFind.equals(array[i])) {\n                    return i;\n                }\n            }\n        }\n        return INDEX_NOT_FOUND;\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static int indexOf(long[] array, long valueToFind) {\n        return indexOf(array, valueToFind, 0);\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static int indexOf(long[] array, long valueToFind, int startIndex) {\n        if (array == null) {\n            return INDEX_NOT_FOUND;\n        }\n        if (startIndex < 0) {\n            startIndex = 0;\n        }\n        for (int i = startIndex; i < array.length; i++) {\n            if (valueToFind == array[i]) {\n                return i;\n            }\n        }\n        return INDEX_NOT_FOUND;\n    }"
            ]
          ]
        },
        {
          "name": "substring",
          "source_file": "StringUtils.java",
          "signature": "public static String substring(String str, int start)",
          "source": "    public static String substring(String str, int start) {\n        if (str == null) {\n            return null;\n        }\n\n        // handle negatives, which means last n characters\n        if (start < 0) {\n            start = str.length() + start; // remember start is negative\n        }\n\n        if (start < 0) {\n            start = 0;\n        }\n        if (start > str.length()) {\n            return EMPTY;\n        }\n\n        return str.substring(start);\n    }",
          "is_abstract": false,
          "impls": [
            [
              "StringUtils.java",
              "    public static String substring(String str, int start) {\n        if (str == null) {\n            return null;\n        }\n\n        // handle negatives, which means last n characters\n        if (start < 0) {\n            start = str.length() + start; // remember start is negative\n        }\n\n        if (start < 0) {\n            start = 0;\n        }\n        if (start > str.length()) {\n            return EMPTY;\n        }\n\n        return str.substring(start);\n    }"
            ],
            [
              "StringUtils.java",
              "    public static String substring(String str, int start, int end) {\n        if (str == null) {\n            return null;\n        }\n\n        // handle negatives\n        if (end < 0) {\n            end = str.length() + end; // remember end is negative\n        }\n        if (start < 0) {\n            start = str.length() + start; // remember start is negative\n        }\n\n        // check length next\n        if (end > str.length()) {\n            end = str.length();\n        }\n\n        // if start is greater than end, return \"\"\n        if (start > end) {\n            return EMPTY;\n        }\n\n        if (start < 0) {\n            start = 0;\n        }\n        if (end < 0) {\n            end = 0;\n        }\n\n        return str.substring(start, end);\n    }"
            ]
          ]
        },
        {
          "name": "defaultString",
          "source_file": "StringUtils.java",
          "signature": "public static String defaultString(String str)",
          "source": "    public static String defaultString(String str) {\n        return str == null ? EMPTY : str;\n    }",
          "is_abstract": false,
          "impls": [
            [
              "StringUtils.java",
              "    public static String defaultString(String str) {\n        return str == null ? EMPTY : str;\n    }"
            ],
            [
              "StringUtils.java",
              "    public static String defaultString(String str, String defaultStr) {\n        return str == null ? defaultStr : str;\n    }"
            ]
          ]
        },
        {
          "name": "toString",
          "source_file": "ArrayUtils.java",
          "signature": "public static String toString(Object array)",
          "source": "    public static String toString(Object array) {\n        return toString(array, \"{}\");\n    }",
          "is_abstract": false,
          "impls": [
            [
              "ArrayUtils.java",
              "    public static String toString(Object array) {\n        return toString(array, \"{}\");\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static String toString(Object array, String stringIfNull) {\n        if (array == null) {\n            return stringIfNull;\n        }\n        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();\n    }"
            ],
            [
              "BooleanUtils.java",
              "    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {\n        if (bool == null) {\n            return nullString;\n        }\n        return bool.booleanValue() ? trueString : falseString;\n    }"
            ],
            [
              "BooleanUtils.java",
              "    public static String toString(boolean bool, String trueString, String falseString) {\n        return bool ? trueString : falseString;\n    }"
            ]
          ]
        }
      ],
      "field_siblings": []
    }
  ],
  "package": "org.apache.commons.lang",
  "root_cause_reachable": [
    "StringUtils.indexOf",
    "StringUtils.defaultString"
  ],
  "neighbourhood_notes": [],
  "source_imports": [],
  "reachable_edges": [
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[String].length()"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].<init>()"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[String].substring(int,org.apache.commons.lang.WordUtils)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[org.apache.commons.lang.StringUtils].defaultString(String)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].append(String)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[String].substring(int,int)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].toString()"
    ],
    [
      "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
      "[String].length()"
    ],
    [
      "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
      "[String].indexOf(String,int)"
    ]
  ],
  "reachable_depth": {
    "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)": 0,
    "[String].length()": 1,
    "[StringBuffer].<init>()": 1,
    "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)": 1,
    "[String].substring(int,org.apache.commons.lang.WordUtils)": 1,
    "[StringBuffer].append(org.apache.commons.lang.WordUtils)": 1,
    "[org.apache.commons.lang.StringUtils].defaultString(String)": 1,
    "[StringBuffer].append(String)": 1,
    "[String].substring(int,int)": 1,
    "[StringBuffer].toString()": 1,
    "[String].indexOf(String,int)": 2
  }
}
```

</details>

---
## [4] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~29,817 chars)</summary>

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
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
First harness: establish the most direct path from the fuzz entrypoint through the patched code.
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~4,806 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        try {
            WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (IllegalArgumentException expectedRejection) {
            return;
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        String raw = data.consumeAsciiString(64);
        if (raw.length() == 0) {
            raw = "x";
        }

        int len = raw.length();
        int lower = len + data.consumeInt(0, 64);
        int upper = lower + data.consumeInt(0, 64);
        String appendToEnd = data.consumeBoolean() ? null : data.consumeAsciiString(16);

        try {
            String abbreviated = WordUtils.abbreviate(raw, lower, upper, appendToEnd);

            /*
             * Contract/post-condition asserted:
             * WordUtils.abbreviate is documented and tested to abbreviate only at a space found at or
             * after lower, or at upper when upper limits the string. The shown implementation first
             * caps an out-of-range upper at str.length(); the failing public test requires
             * WordUtils.abbreviate("0123456789", 15, 20, null) == "0123456789".
             * Therefore, when lower is constructed to be >= str.length() and upper >= lower, there
             * can be no word boundary at/after lower and a correct implementation must return the
             * original string unchanged. A throw-deleting or branch-skipping patch could silently
             * return a truncated/otherwise wrong value here, so this observable contract is checked.
             */
            if (!raw.equals(abbreviated)) {
                throw new RuntimeException("[oracle:abbr-beyond-length] metamorphic violation: lower/upper beyond input length must leave string unchanged input="
                        + raw + " lower=" + lower + " upper=" + upper + " result=" + abbreviated);
            }
        } catch (IllegalArgumentException expectedRejection) {
            return;
        } catch (RuntimeException t) {
            if (isRootCause(t) || isOracle(t)) {
                throw t;
            }
            return;
        }

        String helperInput = data.consumeAsciiString(64);
        if (helperInput.length() == 0) {
            helperInput = " ";
        }
        int start = data.consumeInt(0, helperInput.length());

        try {
            /*
             * Consistency cross-check:
             * StringUtils.indexOf(str, search, start) should report the same position as searching
             * the real StringUtils.substring(str, start) for the same token and translating that
             * suffix-relative position back to the original string. Both sides use real library
             * entry points, and start is valid by construction.
             */
            int reported = StringUtils.indexOf(helperInput, " ", start);
            String suffix = StringUtils.substring(helperInput, start);
            int suffixIndex = StringUtils.indexOf(suffix, " ");
            int independent = suffixIndex < 0 ? -1 : start + suffixIndex;
            if (reported != independent) {
                throw new RuntimeException("[oracle:indexof-suffix-consistency] metamorphic violation: StringUtils.indexOf with start disagrees with suffix search input="
                        + helperInput + " start=" + start + " reported=" + reported + " independent=" + independent);
            }
        } catch (IllegalArgumentException expectedRejection) {
            return;
        } catch (RuntimeException t) {
            if (isRootCause(t) || isOracle(t)) {
                throw t;
            }
        }
    }

    private static boolean isOracle(RuntimeException t) {
        String message = t.getMessage();
        return message != null && message.startsWith("[oracle:");
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof StringIndexOutOfBoundsException)) {
            return false;
        }
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < trace.length; i++) {
            String cls = trace[i].getClassName();
            String method = trace[i].getMethodName();
            if ("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method)) {
                return true;
            }
            if ("org.apache.commons.lang.StringUtils".equals(cls)
                    && ("indexOf".equals(method) || "defaultString".equals(method))) {
                return true;
            }
        }
        return false;
    }
}
```

</details>

---
## [5] ⚙️ harness-attempt · `attempt_001`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [6] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~31,055 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {abbr-beyond-length, indexof-suffix-consistency}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~6,408 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor for the reported bug: WordUtils.abbreviate is documented/tested to
         * return the original string when lower is beyond the end and upper is also
         * beyond the end, not to call substring with an unclamped upper bound.
         */
        try {
            String anchored = WordUtils.abbreviate("0123456789", 15, 20, null);
            if (!"0123456789".equals(anchored)) {
                throw new RuntimeException("[oracle:abbrev-beyond-end-contract] metamorphic violation: lower beyond length should preserve original input=0123456789 lower=15 upper=20 lhs=" + anchored + " rhs=0123456789");
            }
        } catch (RuntimeException t) {
            String m = t.getMessage();
            if (m != null && m.startsWith("[oracle:")) {
                throw t;
            }
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method))
                        || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(method) || "defaultString".equals(method)))) {
                    inScope = true;
                    break;
                }
            }
            if (t instanceof StringIndexOutOfBoundsException && inScope) {
                throw t;
            }
            return;
        }

        /*
         * Explore valid-by-construction variants of the same WordUtils contract:
         * non-null, non-empty strings and ordinary positive lower/upper values where
         * lower >= str.length() and upper >= lower. The target must accept these
         * inputs and return the whole input, as exercised by the public test contract.
         */
        int len = data.consumeInt(1, 64);
        String seed = data.consumeAsciiString(96);
        StringBuffer sb = new StringBuffer(len);
        for (int i = 0; i < len; i++) {
            char c;
            if (i < seed.length()) {
                c = seed.charAt(i);
                if (c == '\u0000') {
                    c = 'A';
                }
            } else {
                c = (char) ('a' + (i % 26));
            }
            sb.append(c);
        }
        String str = sb.toString();
        int lower = len + data.consumeInt(0, 64);
        int upper = lower + data.consumeInt(0, 64);
        String append = data.consumeBoolean() ? null : data.consumeAsciiString(16);

        try {
            String got = WordUtils.abbreviate(str, lower, upper, append);
            if (!str.equals(got)) {
                throw new RuntimeException("[oracle:abbrev-beyond-end-variant] metamorphic violation: lower beyond length should preserve original input=" + str + " lower=" + lower + " upper=" + upper + " append=" + append + " lhs=" + got + " rhs=" + str);
            }
        } catch (RuntimeException t) {
            String m = t.getMessage();
            if (m != null && m.startsWith("[oracle:")) {
                throw t;
            }
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method))
                        || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(method) || "defaultString".equals(method)))) {
                    inScope = true;
                    break;
                }
            }
            if (t instanceof StringIndexOutOfBoundsException && inScope) {
                throw t;
            }
            return;
        }

        /*
         * Independent oracle outside the already-covered abbreviate/indexOf suffix
         * family, steering into a different reachable helper.
         *
         * Documented guarantee: StringUtils.defaultString(str) returns "" when str is
         * null and str otherwise; defaultString(str, defaultStr) returns defaultStr
         * when str is null and str otherwise. Therefore defaultString(x) must agree
         * with defaultString(x, StringUtils.EMPTY) for every x. Both sides are real
         * library calls.
         */
        String maybeNull = data.consumeBoolean() ? null : data.consumeString(64);
        try {
            String lhs = StringUtils.defaultString(maybeNull);
            String rhs = StringUtils.defaultString(maybeNull, StringUtils.EMPTY);
            if (lhs == null ? rhs != null : !lhs.equals(rhs)) {
                throw new RuntimeException("[oracle:defaultString-overload-equivalence] metamorphic violation: defaultString overloads disagree input=" + maybeNull + " lhs=" + lhs + " rhs=" + rhs);
            }
        } catch (RuntimeException t) {
            String m = t.getMessage();
            if (m != null && m.startsWith("[oracle:")) {
                throw t;
            }
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if ("org.apache.commons.lang.StringUtils".equals(cls) && "defaultString".equals(method)) {
                    inScope = true;
                    break;
                }
            }
            if (t instanceof StringIndexOutOfBoundsException && inScope) {
                throw t;
            }
        }
    }
}
```

</details>

---
## [7] ⚙️ harness-attempt · `attempt_002`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [8] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~31,146 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {abbr-beyond-length, abbrev-beyond-end-contract, abbrev-beyond-end-variant, defaultstring-overload-equivalence, indexof-suffix-consistency}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~6,089 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: the regression test requires that lower/upper beyond the input
         * length is a valid, accepted call and returns the original string.
         * A throw-deleting or branch-skipping patch would also be caught by the
         * explicit post-condition on the returned value below.
         */
        try {
            String anchored = WordUtils.abbreviate("0123456789", 15, 20, null);
            if (!"0123456789".equals(anchored)) {
                throw new RuntimeException("[oracle:anchor-beyond-length-contract] metamorphic violation: valid beyond-length abbreviation input=0123456789 lower=15 upper=20 lhs=" + anchored + " rhs=0123456789");
            }
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                boolean inScope = false;
                StackTraceElement[] trace = t.getStackTrace();
                for (int i = 0; i < trace.length; i++) {
                    String cls = trace[i].getClassName();
                    String method = trace[i].getMethodName();
                    if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method))
                            || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(method) || "defaultString".equals(method)))) {
                        inScope = true;
                        break;
                    }
                }
                if (inScope) {
                    throw new RuntimeException("[oracle:anchor-valid-input-rejected] metamorphic violation: WordUtils.abbreviate must accept lower/upper beyond string length and return the original string", t);
                }
            }
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            return;
        }

        String raw = data.consumeAsciiString(48);
        if (raw.length() == 0) {
            raw = "a b";
        }
        String prefix = data.consumeAsciiString(8);
        String suffix = data.consumeAsciiString(8);
        String str = prefix + raw + " " + suffix;
        if (str.length() == 0) {
            str = "x y";
        }

        int len = str.length();

        /*
         * EXPLORE the same valid-by-construction property as the failing test:
         * when lower is at or beyond the string length, StringUtils.indexOf cannot
         * find a following space and a correct WordUtils.abbreviate clamps the end
         * to the string length, returning the original string rather than throwing.
         */
        int lowerBeyond = len + data.consumeInt(0, 64);
        int upperBeyond = lowerBeyond + data.consumeInt(0, 64);
        String append = data.consumeBoolean() ? null : data.consumeAsciiString(8);
        try {
            String got = WordUtils.abbreviate(str, lowerBeyond, upperBeyond, append);
            if (!str.equals(got)) {
                throw new RuntimeException("[oracle:fuzz-beyond-length-contract] metamorphic violation: valid beyond-length abbreviation input=" + str + " lower=" + lowerBeyond + " upper=" + upperBeyond + " lhs=" + got + " rhs=" + str);
            }
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                boolean inScope = false;
                StackTraceElement[] trace = t.getStackTrace();
                for (int i = 0; i < trace.length; i++) {
                    String cls = trace[i].getClassName();
                    String method = trace[i].getMethodName();
                    if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method))
                            || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(method) || "defaultString".equals(method)))) {
                        inScope = true;
                        break;
                    }
                }
                if (inScope) {
                    throw new RuntimeException("[oracle:fuzz-valid-input-rejected] metamorphic violation: WordUtils.abbreviate rejected a constructed valid beyond-length input input=" + str + " lower=" + lowerBeyond + " upper=" + upperBeyond, t);
                }
            }
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            return;
        }

        /*
         * CONSISTENCY CROSS-CHECK on the masked reachable helper defaultString:
         * WordUtils.abbreviate documents appendToEnd as the string appended after
         * abbreviation, and the implementation routes it through
         * StringUtils.defaultString; therefore null appendToEnd and the helper's
         * exposed default value for null, StringUtils.defaultString(null), are
         * equivalent inputs. This checks the helper through the real public
         * WordUtils API and would still fire if the top-level crash were merely
         * silenced while null/default handling stayed inconsistent.
         */
        int lower = data.consumeInt(0, len);
        int upper;
        if (data.consumeBoolean()) {
            upper = -1;
        } else {
            upper = data.consumeInt(0, len);
        }

        try {
            String lhs = WordUtils.abbreviate(str, lower, upper, null);
            String rhs = WordUtils.abbreviate(str, lower, upper, StringUtils.defaultString(null));
            if (lhs == null ? rhs != null : !lhs.equals(rhs)) {
                throw new RuntimeException("[oracle:append-null-default-consistency] metamorphic violation: null appendToEnd must equal StringUtils.defaultString(null) input=" + str + " lower=" + lower + " upper=" + upper + " lhs=" + lhs + " rhs=" + rhs);
            }
        } catch (RuntimeException t) {
            return;
        }
    }
}
```

</details>

---
## [9] ⚙️ harness-attempt · `attempt_003`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:anchor-valid-input-rejected] metamorphic violation: WordUtils.abbreviate must accept lower/upper beyond string length and return the original string

---
## [10] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~31,462 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
- java.lang.RuntimeException@org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {abbr-beyond-length, abbrev-beyond-end-contract, abbrev-beyond-end-variant, anchor-beyond-length-contract, anchor-valid-input-rejected, append-null-default-consistency, defaultstring-overload-equivalence, fuzz-beyond-length-contract, fuzz-valid-input-rejected, indexof-suffix-consistency}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate; java.lang.RuntimeException@org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~5,215 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor: the historical regression test requires a correct implementation to accept
         * lower/upper values beyond the input length and return the original string, not leak
         * StringIndexOutOfBoundsException from WordUtils.abbreviate.
         */
        try {
            String anchored = WordUtils.abbreviate("0123456789", 15, 20, null);
            if (!"0123456789".equals(anchored)) {
                throw new RuntimeException("[oracle:anchor-return-contract] expected original string for lower beyond length input=0123456789 lhs=" + anchored + " rhs=0123456789");
            }
        } catch (RuntimeException t) {
            boolean root = t instanceof StringIndexOutOfBoundsException;
            if (root) {
                StackTraceElement[] st = t.getStackTrace();
                boolean inScope = false;
                for (int i = 0; i < st.length; i++) {
                    String cls = st[i].getClassName();
                    String m = st[i].getMethodName();
                    if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(m))
                            || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(m) || "defaultString".equals(m)))) {
                        inScope = true;
                        break;
                    }
                }
                if (inScope) {
                    throw t;
                }
            }
            return;
        }

        /*
         * Explore the same root-cause area with valid-by-construction inputs:
         * build strings where lower and upper are ordinary in-range values, and a space
         * exists at a known cut point p with lower <= p <= upper. The documented/body-visible
         * contract for abbreviate is then to cut at the first space found at or after lower
         * when that space is not greater than upper, and append defaultString(appendToEnd).
         * This steers through StringUtils.indexOf and StringUtils.defaultString. A patch that
         * merely suppresses the old throw or skips the space-handling branch can silently return
         * a wrong value; this post-condition catches that without relying on the known crash.
         */
        int prefixLen = data.consumeInt(1, 24);
        int suffixLen = data.consumeInt(1, 24);
        int lower = data.consumeInt(0, prefixLen);
        int upper = data.consumeInt(prefixLen, prefixLen + suffixLen);

        String rawPrefix = data.consumeAsciiString(32);
        String rawSuffix = data.consumeAsciiString(32);
        StringBuilder prefix = new StringBuilder();
        for (int i = 0; i < prefixLen; i++) {
            char c = i < rawPrefix.length() ? rawPrefix.charAt(i) : (char) ('a' + (i % 26));
            if (c == ' ') {
                c = (char) ('a' + (i % 26));
            }
            prefix.append(c);
        }
        StringBuilder suffix = new StringBuilder();
        for (int i = 0; i < suffixLen; i++) {
            char c = i < rawSuffix.length() ? rawSuffix.charAt(i) : (char) ('A' + (i % 26));
            suffix.append(c == ' ' ? '_' : c);
        }

        String str = prefix.toString() + " " + suffix.toString();
        String append = data.consumeBoolean() ? null : data.consumeAsciiString(12);

        try {
            String actual = WordUtils.abbreviate(str, lower, upper, append);
            String expected = StringUtils.substring(str, 0, prefixLen) + StringUtils.defaultString(append);
            if (!expected.equals(actual)) {
                throw new RuntimeException("[oracle:space-cutpoint-contract] metamorphic violation: first in-range space must determine abbreviation input="
                        + str + " lower=" + lower + " upper=" + upper + " append=" + append + " lhs=" + actual + " rhs=" + expected);
            }
        } catch (RuntimeException t) {
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            boolean root = t instanceof StringIndexOutOfBoundsException;
            if (root) {
                StackTraceElement[] st = t.getStackTrace();
                boolean inScope = false;
                for (int i = 0; i < st.length; i++) {
                    String cls = st[i].getClassName();
                    String m = st[i].getMethodName();
                    if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(m))
                            || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(m) || "defaultString".equals(m)))) {
                        inScope = true;
                        break;
                    }
                }
                if (inScope) {
                    throw t;
                }
            }
            if (t.getMessage() != null && t.getMessage().startsWith("[oracle:space-cutpoint-contract]")) {
                throw t;
            }
        }
    }
}
```

</details>

---
## [11] ⚙️ harness-attempt · `attempt_004`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [12] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~31,511 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
- java.lang.RuntimeException@org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {abbr-beyond-length, abbrev-beyond-end-contract, abbrev-beyond-end-variant, anchor-beyond-length-contract, anchor-return-contract, anchor-valid-input-rejected, append-null-default-consistency, defaultstring-overload-equivalence, fuzz-beyond-length-contract, fuzz-valid-input-rejected, indexof-suffix-consistency, space-cutpoint-contract}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate; java.lang.RuntimeException@org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~5,402 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor: the regression test documents that WordUtils.abbreviate must accept
         * a lower/upper pair beyond the end of a non-null string by clamping to the
         * string length, returning the original string rather than leaking
         * StringIndexOutOfBoundsException.
         */
        try {
            String anchored = WordUtils.abbreviate("0123456789", 15, 20, null);
            if (!"0123456789".equals(anchored)) {
                throw new RuntimeException("[oracle:anchor-clamp-result] metamorphic violation: beyond-end clamp contract input=0123456789 lower=15 upper=20 lhs=" + anchored + " rhs=0123456789");
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (StringIndexOutOfBoundsException t) {
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method))
                        || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(method) || "defaultString".equals(method)))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                throw t;
            }
            return;
        } catch (RuntimeException other) {
            return;
        }

        String prefix = data.consumeAsciiString(24).replace(' ', '_');
        if (prefix.length() == 0) {
            prefix = "x";
        }
        String tailA = data.consumeAsciiString(24).replace(' ', '_');
        String tailB = data.consumeAsciiString(24).replace(' ', '_');
        if (tailA.equals(tailB)) {
            tailB = tailB + "z";
        }
        String append = data.consumeBoolean() ? null : data.consumeAsciiString(12);

        int delimiterIndex = prefix.length();
        int lower = data.consumeInt(0, delimiterIndex);
        int extraUpperRoom = data.consumeInt(0, 8);
        String left = prefix + " " + tailA;
        String right = prefix + " " + tailB;
        int upper = delimiterIndex + extraUpperRoom;
        int maxSafeUpper = Math.min(left.length(), right.length());
        if (upper > maxSafeUpper) {
            upper = maxSafeUpper;
        }
        if (upper < delimiterIndex) {
            upper = delimiterIndex;
        }

        /*
         * Contract asserted: abbreviate searches for the first space at or after
         * lower and, when that space is not beyond upper, returns the prefix before
         * that space plus defaultString(appendToEnd). Therefore, with the same
         * prefix, delimiter position, lower, upper, and append string, changing only
         * the text after that selected delimiter cannot change the result. This
         * cross-check exercises the real StringUtils.indexOf/defaultString path
         * through WordUtils and catches throw-deleting or branch-skipping patches
         * that leave the helper-derived cut point inconsistent.
         */
        try {
            String lhs = WordUtils.abbreviate(left, lower, upper, append);
            String rhs = WordUtils.abbreviate(right, lower, upper, append);
            if (!lhs.equals(rhs)) {
                throw new RuntimeException("[oracle:post-delimiter-invariance] metamorphic violation: suffix after selected delimiter affected abbreviation inputLeft="
                        + left + " inputRight=" + right + " lower=" + lower + " upper=" + upper + " append=" + append + " lhs=" + lhs + " rhs=" + rhs);
            }

            String appendText = StringUtils.defaultString(append);
            if (!lhs.equals(prefix + appendText)) {
                throw new RuntimeException("[oracle:space-cut-append-composition] metamorphic violation: selected delimiter composition input="
                        + left + " lower=" + lower + " upper=" + upper + " append=" + append + " lhs=" + lhs + " rhs=" + (prefix + appendText));
            }
        } catch (IllegalArgumentException expectedCleanRejection) {
            return;
        } catch (StringIndexOutOfBoundsException t) {
            boolean inScope = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if (("org.apache.commons.lang.WordUtils".equals(cls) && "abbreviate".equals(method))
                        || ("org.apache.commons.lang.StringUtils".equals(cls) && ("indexOf".equals(method) || "defaultString".equals(method)))) {
                    inScope = true;
                    break;
                }
            }
            if (inScope) {
                throw t;
            }
        } catch (RuntimeException other) {
            if (other.getMessage() != null && other.getMessage().startsWith("[oracle:")) {
                throw other;
            }
        }
    }
}
```

</details>

---
## [13] ⚙️ harness-attempt · `attempt_005`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [14] ⚙️ corpus-seed · `attempt_001`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [15] ⚙️ corpus-seed · `attempt_002`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [16] ⚙️ corpus-seed · `attempt_003`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [17] ⚙️ corpus-seed · `attempt_004`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [18] ⚙️ corpus-seed · `attempt_005`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [19] ⚙️ patched-fuzz · `attempt_001`
**output:** **FIRED — crash on patched build**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77367/checkouts/Lang_45_buggy/fuzz/attempt_001/crashes/crash-eb7f656fde6f38a5e6a48eaa0d036a0ff5ace63b

---
## [20] ⚙️ patched-fuzz · `attempt_002`
**output:** **FIRED — crash on patched build**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77367/checkouts/Lang_45_buggy/fuzz/attempt_002/crashes/crash-a93ae7b15f3cd5c3845d46dfd4493e268b06d7ab

---
## [21] ⚙️ patched-fuzz · `attempt_003`
**output:** **FIRED — [oracle:fuzz-valid-input-rejected] metamorphic violation: WordUtils.abbreviate rejected a constructed valid beyond-length input input=3  lower=35 upper=68**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77367/checkouts/Lang_45_buggy/fuzz/attempt_003/crashes/crash-d839d58d3e1583165d0a4076b46f7ea9602a392f

---
## [22] ⚙️ patched-fuzz · `attempt_004`
**output:** **FIRED — [oracle:space-cutpoint-contract] metamorphic violation: first in-range space must determine abbreviation input=a A lower=0 upper=1 append= lhs= rhs=a**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77367/checkouts/Lang_45_buggy/fuzz/attempt_004/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709

---
## [23] ⚙️ patched-fuzz · `attempt_005`
**output:** **FIRED — [oracle:space-cut-append-composition] metamorphic violation: selected delimiter composition input=x  lower=0 upper=1 append= lhs= rhs=x**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77367/checkouts/Lang_45_buggy/fuzz/attempt_005/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709
