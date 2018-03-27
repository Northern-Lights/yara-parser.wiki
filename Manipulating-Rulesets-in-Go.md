Below, we are given a fairly simple YARA ruleset.  It has an import and one rule with metadata, a string, and a condition.

```yara
import "pe"               

rule exe {                
meta:                     
  description = "Checks for usual DOS header and 64-bit flag in PE file"                                 
  version = 1             
  active = false          
strings:                  
  $s1 = "This program cannot"                       
condition:                
  all of them and pe.is_64bit()                     
}
```

Our goal will be to change the version number, set the rule to "active = true", and add a string `$s2 = ".text" fullword`.  The following Go code does this:

```go
package main

import (
	"fmt"
	"os"

	"github.com/Northern-Lights/yara-parser/data"
	"github.com/Northern-Lights/yara-parser/grammar"
)

func main() {
	// Open the YARA file
	fname := os.Args[1]
	f, err := os.Open(fname)
	if err != nil {
		panic(err)
	}

	// Get the ruleset
	ruleset, err := grammar.Parse(f, os.Stderr)
	if err != nil {
		panic(err)
	}

	// Create a new string
	newString := data.String{
		ID:        "$s2",
		Type:      data.TypeString,
		Text:      ".text",
		Modifiers: data.StringModifiers{Fullword: true},
	}

	// Add the new string to the rule
	rule := &ruleset.Rules[0] // Pointer, because we want to modify the rule
	rule.Strings = append(rule.Strings, newString)

	// Update the version and set it to active.
	// rule.Meta is not a map field; it MUST be a slice
	// because duplicate keys are allowed in YARA metas
	for i := range rule.Meta {
		k, v := rule.Meta[i].Key, rule.Meta[i].Val
		switch k {
		case "version":
			vnum, ok := v.(int64)
			if !ok {
				panic("version should have been int64")
			}
			rule.Meta[i].Val = vnum + 1

		case "active":
			rule.Meta[i].Val = true
		}
	}

	// Now print out the updated rule
	fmt.Println(ruleset.Serialize())
}
```

Assuming the files were named `test.yar` and `test.go`, respectively, the output looks like the following:

`go run test.go test.yar`

```yara
import "pe"               

rule exe {                
meta:                     
  description = "Checks for usual DOS header and 64-bit flag in PE file"                                 
  version = 2             
  active = true           
strings:                  
  $s1 = "This program cannot"                       
  $s2 = ".text" fullword  
condition:                
  all of them and pe.is_64bit()                     
}
```

Notice the metadata has changed, and `$s2` has been added to the list of strings.

Some caveats include the following:

- The condition is just a string, and the addition of `$s2` is valid only because the condition contains `all of them`.  If the condition were originally `$s1 and pe.is_64bit()`, then `$s2` would have to be added to the condition's text string, otherwise it would not compile as a YARA rule.
- Indenting is assumed to be 2 spaces
- See issue #11: comments are stripped from the ruleset