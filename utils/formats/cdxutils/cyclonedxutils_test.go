package cdxutils

import (
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/gofrog/datastructures"
	xrayutils "github.com/jfrog/jfrog-client-go/xray/services/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppendProperties(t *testing.T) {
	tests := []struct {
		name          string
		properties    *[]cyclonedx.Property
		newProperties []cyclonedx.Property
		expected      *[]cyclonedx.Property
	}{
		{
			name:          "Append new properties",
			properties:    &[]cyclonedx.Property{{Name: "key1", Value: "value1"}},
			newProperties: []cyclonedx.Property{{Name: "key2", Value: "value2"}},
			expected:      &[]cyclonedx.Property{{Name: "key1", Value: "value1"}, {Name: "key2", Value: "value2"}},
		},
		{
			name:          "Do not append existing property",
			properties:    &[]cyclonedx.Property{{Name: "key1", Value: "value1"}},
			newProperties: []cyclonedx.Property{{Name: "key1", Value: "newValue"}},
			expected:      &[]cyclonedx.Property{{Name: "key1", Value: "value1"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := AppendProperties(tt.properties, tt.newProperties...)
			assert.Equal(t, tt.expected, result, "Expected properties do not match")
		})
	}
}

func TestSearchDependencyEntry(t *testing.T) {
	tests := []struct {
		name         string
		dependencies *[]cyclonedx.Dependency
		ref          string
		expected     *cyclonedx.Dependency
	}{
		{
			name:         "Find existing dependency",
			dependencies: &[]cyclonedx.Dependency{{Ref: "dep1"}, {Ref: "dep2"}},
			ref:          "dep1",
			expected:     &cyclonedx.Dependency{Ref: "dep1"},
		},
		{
			name:         "Dependency not found",
			dependencies: &[]cyclonedx.Dependency{{Ref: "dep1"}, {Ref: "dep2"}},
			ref:          "dep3",
			expected:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SearchDependencyEntry(tt.dependencies, tt.ref)
			assert.Equal(t, tt.expected, result, "Expected dependency entry does not match")
		})
	}
}

func TestGetJfrogRelationProperty(t *testing.T) {
	tests := []struct {
		name      string
		component *cyclonedx.Component
		expected  ComponentRelation
	}{
		{
			name:      "Component with nil properties",
			component: &cyclonedx.Component{BOMRef: "comp1", Properties: nil},
			expected:  UnknownRelation,
		},
		{
			name:      "Component with empty properties",
			component: &cyclonedx.Component{BOMRef: "comp1", Properties: &[]cyclonedx.Property{}},
			expected:  UnknownRelation,
		},
		{
			name: "Component without jfrog:dependency:type property",
			component: &cyclonedx.Component{
				BOMRef:     "comp1",
				Properties: &[]cyclonedx.Property{{Name: "other:property", Value: "value"}},
			},
			expected: UnknownRelation,
		},
		{
			name: "Component with empty jfrog:dependency:type value",
			component: &cyclonedx.Component{
				BOMRef:     "comp1",
				Properties: &[]cyclonedx.Property{{Name: JfrogRelationProperty, Value: ""}},
			},
			expected: UnknownRelation,
		},
		{
			name: "Component with root relation",
			component: &cyclonedx.Component{
				BOMRef:     "root",
				Properties: &[]cyclonedx.Property{{Name: JfrogRelationProperty, Value: string(RootRelation)}},
			},
			expected: RootRelation,
		},
		{
			name: "Component with direct relation",
			component: &cyclonedx.Component{
				BOMRef: "comp1",
				Properties: &[]cyclonedx.Property{
					{Name: "some:other:property", Value: "value1"},
					{Name: JfrogRelationProperty, Value: string(DirectRelation)},
					{Name: "another:property", Value: "value2"},
				},
			},
			expected: DirectRelation,
		},
		{
			name: "Component with transitive relation",
			component: &cyclonedx.Component{
				BOMRef:     "trans1",
				Properties: &[]cyclonedx.Property{{Name: JfrogRelationProperty, Value: string(TransitiveRelation)}},
			},
			expected: TransitiveRelation,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetJfrogRelationProperty(tt.component)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestGetComponentRelation(t *testing.T) {
	tests := []struct {
		name         string
		bom          *cyclonedx.BOM
		componentRef string
		expected     ComponentRelation
	}{
		{
			name:         "Unknown - Nil BOM",
			bom:          nil,
			componentRef: "comp1",
			expected:     UnknownRelation,
		},
		{
			name: "Unknown - BOM with nil components",
			bom: &cyclonedx.BOM{
				Components: nil,
			},
			componentRef: "comp1",
			expected:     UnknownRelation,
		},
		{
			name: "Unknown - Component not found in BOM",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
				},
			},
			componentRef: "comp1",
			expected:     UnknownRelation,
		},
		{
			name: "Unknown - Component found but not library type",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeFile, Name: "File Component"},
				},
			},
			componentRef: "comp1",
			expected:     UnknownRelation,
		},
		{
			name: "Root - identified as root dependency",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
				},
			},
			componentRef: "root",
			expected:     RootRelation,
		},
		{
			name: "Root - identified when no dependencies exist",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
				},
			},
			componentRef: "root",
			expected:     RootRelation,
		},
		{
			name: "Root - Multiple root dependencies",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component 1"},
					{BOMRef: "root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component 2"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root1", Dependencies: &[]string{"comp1"}},
					{Ref: "root2", Dependencies: &[]string{"comp2"}},
				},
			},
			componentRef: "root2",
			expected:     RootRelation,
		},
		{
			name: "Root - child of metadata component",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "project-path-sha",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Project Source",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root"},
					{BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 1"},
					{BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 2"},
					{BOMRef: "lib3", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "project-path-sha", Dependencies: &[]string{"root"}},
					{Ref: "root", Dependencies: &[]string{"lib1", "lib2"}},
					{Ref: "lib1", Dependencies: &[]string{"lib3"}},
				},
			},
			componentRef: "root",
			expected:     RootRelation,
		},
		{
			name: "Root - stand alone from metadata component",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "project-path-sha",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Empty Metadata",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "project-path-sha", Type: cyclonedx.ComponentTypeFile, Name: "Empty Metadata"},
					{BOMRef: "standalone", Type: cyclonedx.ComponentTypeLibrary, Name: "Standalone"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "project-path-sha", Dependencies: &[]string{"comp1"}},
				},
			},
			componentRef: "standalone",
			expected:     RootRelation,
		},
		{
			name: "Direct - child of root",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
				},
			},
			componentRef: "comp1",
			expected:     DirectRelation,
		},
		{
			name: "Direct - Component both direct and transitive",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
					{BOMRef: "shared", Type: cyclonedx.ComponentTypeLibrary, Name: "Shared Component"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1", "shared"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2"}},
					{Ref: "comp2", Dependencies: &[]string{"shared"}},
				},
			},
			componentRef: "shared",
			expected:     DirectRelation,
		},
		{
			name: "Direct - identified with metadata component connection",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "project-path-sha",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Project Source",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root"},
					{BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 1"},
					{BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 2"},
					{BOMRef: "lib3", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "project-path-sha", Dependencies: &[]string{"root"}},
					{Ref: "root", Dependencies: &[]string{"lib1", "lib2"}},
					{Ref: "lib1", Dependencies: &[]string{"lib3"}},
				},
			},
			componentRef: "lib2",
			expected:     DirectRelation,
		},
		{
			name: "Transitive - identified with metadata component connection",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "project-path-sha",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Project Source",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root"},
					{BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 1"},
					{BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 2"},
					{BOMRef: "lib3", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "project-path-sha", Dependencies: &[]string{"root"}},
					{Ref: "root", Dependencies: &[]string{"lib1", "lib2"}},
					{Ref: "lib1", Dependencies: &[]string{"lib3"}},
				},
			},
			componentRef: "lib3",
			expected:     TransitiveRelation,
		},
		{
			name: "Transitive - child of direct dependency",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2"}},
				},
			},
			componentRef: "comp2",
			expected:     TransitiveRelation,
		},
		{
			name: "Transitive - descendant of a direct dependency",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
					{BOMRef: "comp3", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 3"},
					{BOMRef: "comp4", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 4"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1", "comp2"}},
					{Ref: "comp1", Dependencies: &[]string{"comp3"}},
					{Ref: "comp2", Dependencies: &[]string{"comp3", "comp4"}},
				},
			},
			componentRef: "comp3",
			expected:     TransitiveRelation,
		},
		{
			name: "Transitive - Diamond dependency pattern",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
					{BOMRef: "comp3", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1", "comp2"}},
					{Ref: "comp1", Dependencies: &[]string{"comp3"}},
					{Ref: "comp2", Dependencies: &[]string{"comp3"}},
				},
			},
			componentRef: "comp3",
			expected:     TransitiveRelation,
		},
		{
			name: "Transitive - Circular dependency handling",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2"}},
					{Ref: "comp2", Dependencies: &[]string{"comp1"}}, // Circular reference
				},
			},
			componentRef: "comp2",
			expected:     TransitiveRelation,
		},
		{
			name: "Root - skip generic root, actual roots are dependencies",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "pkg:generic/root", Type: cyclonedx.ComponentTypeLibrary, Name: "Generic Root"},
					{BOMRef: "actual-root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root 1"},
					{BOMRef: "actual-root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root 2"},
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "pkg:generic/root", Dependencies: &[]string{"actual-root1", "actual-root2"}},
					{Ref: "actual-root1", Dependencies: &[]string{"comp1"}},
					{Ref: "actual-root2", Dependencies: &[]string{}},
				},
			},
			componentRef: "actual-root1",
			expected:     RootRelation,
		},
		{
			name: "Direct - both direct and transitive in diff roots",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Root 1"},
					{BOMRef: "root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Root 2"},
					{BOMRef: "intermediate1", Type: cyclonedx.ComponentTypeLibrary, Name: "Intermediate 1"},
					{BOMRef: "intermediate2", Type: cyclonedx.ComponentTypeLibrary, Name: "Intermediate 2"},
					{BOMRef: "target", Type: cyclonedx.ComponentTypeLibrary, Name: "Target Component"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root1", Dependencies: &[]string{"intermediate1"}},
					{Ref: "root2", Dependencies: &[]string{"target"}},
					{Ref: "intermediate1", Dependencies: &[]string{"intermediate2"}},
					{Ref: "intermediate2", Dependencies: &[]string{"target"}},
				},
			},
			componentRef: "target",
			expected:     DirectRelation,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewBOMIndex(tt.bom, true).GetComponentRelation(tt.componentRef)
			assert.Equal(t, tt.expected, result, "Expected component relation does not match")
		})
	}
}

func TestCreateFileOrDirComponent(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected cyclonedx.Component
	}{
		{
			name: "File component",
			path: "/path/to/file.txt",
			expected: cyclonedx.Component{
				BOMRef: "file:f5aa4f4f1380b71acc56750e9f8ff825",
				Type:   cyclonedx.ComponentTypeFile,
				Name:   "/path/to/file.txt",
			},
		},
		{
			name: "Directory component",
			path: "/path/to/directory/",
			expected: cyclonedx.Component{
				BOMRef: "file:0b02f93c6b83cab52b1024d1aebad31c",
				Type:   cyclonedx.ComponentTypeFile,
				Name:   "/path/to/directory/",
			},
		},
		{
			name: "file with special characters and spaces",
			path: "/path/to/file with spaces.txt",
			expected: cyclonedx.Component{
				BOMRef: "file:b24231d78bc53506b3a74b40cf0e1e99",
				Type:   cyclonedx.ComponentTypeFile,
				Name:   "/path/to/file with spaces.txt",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := CreateFileOrDirComponent(tt.path)
			assert.Equal(t, tt.expected, result, "Expected component does not match")
		})
	}
}

func TestSearchComponentByRef(t *testing.T) {
	tests := []struct {
		name       string
		components *[]cyclonedx.Component
		ref        string
		expected   *cyclonedx.Component
	}{
		{
			name:       "Find existing component",
			components: &[]cyclonedx.Component{{BOMRef: "comp1"}, {BOMRef: "comp2"}},
			ref:        "comp1",
			expected:   &cyclonedx.Component{BOMRef: "comp1"},
		},
		{
			name:       "Component not found",
			components: &[]cyclonedx.Component{{BOMRef: "comp1"}, {BOMRef: "comp2"}},
			ref:        "comp3",
			expected:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SearchComponentByRef(tt.components, tt.ref)
			assert.Equal(t, tt.expected, result, "Expected component does not match")
		})
	}
}

func TestGetDirectDependencies(t *testing.T) {
	dependencies := &[]cyclonedx.Dependency{
		{Ref: "comp1", Dependencies: &[]string{"comp2", "comp3"}},
		{Ref: "comp2", Dependencies: &[]string{"comp3"}},
		{Ref: "comp3", Dependencies: &[]string{}},
	}
	tests := []struct {
		name     string
		ref      string
		expected []string
	}{
		{
			name:     "Direct dependencies of comp1",
			ref:      "comp1",
			expected: []string{"comp2", "comp3"},
		},
		{
			name:     "Direct dependencies of comp2",
			ref:      "comp2",
			expected: []string{"comp3"},
		},
		{
			name:     "Direct dependencies of comp3",
			ref:      "comp3",
			expected: []string{},
		},
		{
			name:     "Non-existent component",
			ref:      "comp4",
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetDirectDependencies(dependencies, tt.ref)
			assert.Equal(t, tt.expected, result, "Expected direct dependencies do not match")
		})
	}
}

func TestBOMIndex(t *testing.T) {
	tests := []struct {
		name     string
		bom      *cyclonedx.BOM
		skipRoot bool
		expected *BOMIndex
	}{
		{
			name:     "Nil BOM",
			bom:      nil,
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{},
				parentsByChild: map[string][]*cyclonedx.Component{},
				rootRefs:       datastructures.MakeSet[string](),
			},
		},
		{
			name:     "Empty BOM - no components or dependencies",
			bom:      &cyclonedx.BOM{},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{},
				parentsByChild: map[string][]*cyclonedx.Component{},
				rootRefs:       datastructures.MakeSet[string](),
			},
		},
		{
			name: "Components only - no dependencies",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Lib 1"},
					{BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Lib 2"},
				},
			},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"lib1": {BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Lib 1"},
					"lib2": {BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Lib 2"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{},
				rootRefs:       datastructures.MakeSetFromElements("lib1", "lib2"),
			},
		},
		{
			name: "Simple dependency tree",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					{BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"},
					{BOMRef: "grandchild", Type: cyclonedx.ComponentTypeLibrary, Name: "Grandchild"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"child"}},
					{Ref: "child", Dependencies: &[]string{"grandchild"}},
				},
			},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"root":       {BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					"child":      {BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"},
					"grandchild": {BOMRef: "grandchild", Type: cyclonedx.ComponentTypeLibrary, Name: "Grandchild"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{
					"child":      {{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"}},
					"grandchild": {{BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"}},
				},
				rootRefs: datastructures.MakeSetFromElements("root"),
			},
		},
		{
			name: "Diamond dependency - shared child has multiple parents",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					{BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "A"},
					{BOMRef: "b", Type: cyclonedx.ComponentTypeLibrary, Name: "B"},
					{BOMRef: "shared", Type: cyclonedx.ComponentTypeLibrary, Name: "Shared"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"a", "b"}},
					{Ref: "a", Dependencies: &[]string{"shared"}},
					{Ref: "b", Dependencies: &[]string{"shared"}},
				},
			},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"root":   {BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					"a":      {BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "A"},
					"b":      {BOMRef: "b", Type: cyclonedx.ComponentTypeLibrary, Name: "B"},
					"shared": {BOMRef: "shared", Type: cyclonedx.ComponentTypeLibrary, Name: "Shared"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{
					"a":      {{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"}},
					"b":      {{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"}},
					"shared": {{BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "A"}, {BOMRef: "b", Type: cyclonedx.ComponentTypeLibrary, Name: "B"}},
				},
				rootRefs: datastructures.MakeSetFromElements("root"),
			},
		},
		{
			name: "Dependency entry with nil Dependencies field - skipped",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					{BOMRef: "leaf", Type: cyclonedx.ComponentTypeLibrary, Name: "Leaf"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"leaf"}},
					{Ref: "leaf"},
				},
			},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"root": {BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					"leaf": {BOMRef: "leaf", Type: cyclonedx.ComponentTypeLibrary, Name: "Leaf"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{
					"leaf": {{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"}},
				},
				rootRefs: datastructures.MakeSetFromElements("root"),
			},
		},
		{
			name: "Dependency ref not in components - parent lookup skipped",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					{BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"child"}},
					{Ref: "nonexistent", Dependencies: &[]string{"child"}},
				},
			},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"root":  {BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					"child": {BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{
					"child": {{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"}},
				},
				rootRefs: datastructures.MakeSetFromElements("root"),
			},
		},
		{
			name: "Metadata component as root connector",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "project-sha",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Project",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					{BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "project-sha", Dependencies: &[]string{"root"}},
					{Ref: "root", Dependencies: &[]string{"dep1"}},
				},
			},
			skipRoot: true,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"root": {BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
					"dep1": {BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{
					"dep1": {{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"}},
				},
				rootRefs: datastructures.MakeSetFromElements("root"),
			},
		},
		{
			name: "skipRoot=false with generic root - root not expanded",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "pkg:generic/root", Type: cyclonedx.ComponentTypeLibrary, Name: "Generic Root"},
					{BOMRef: "actual1", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual 1"},
					{BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "pkg:generic/root", Dependencies: &[]string{"actual1"}},
					{Ref: "actual1", Dependencies: &[]string{"dep1"}},
				},
			},
			skipRoot: false,
			expected: &BOMIndex{
				componentByRef: map[string]*cyclonedx.Component{
					"pkg:generic/root": {BOMRef: "pkg:generic/root", Type: cyclonedx.ComponentTypeLibrary, Name: "Generic Root"},
					"actual1":          {BOMRef: "actual1", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual 1"},
					"dep1":             {BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
				},
				parentsByChild: map[string][]*cyclonedx.Component{
					"actual1": {{BOMRef: "pkg:generic/root", Type: cyclonedx.ComponentTypeLibrary, Name: "Generic Root"}},
					"dep1":    {{BOMRef: "actual1", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual 1"}},
				},
				rootRefs: datastructures.MakeSetFromElements("pkg:generic/root"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewBOMIndex(tt.bom, tt.skipRoot)
			assert.Equal(t, tt.expected, result, "Expected BOMIndex does not match")
		})
	}
}

func TestBOMIndex_GetComponent(t *testing.T) {
	bom := &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{
			{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
			{BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"},
		},
		Dependencies: &[]cyclonedx.Dependency{
			{Ref: "root", Dependencies: &[]string{"child"}},
		},
	}
	idx := NewBOMIndex(bom, true)

	tests := []struct {
		name     string
		ref      string
		expected *cyclonedx.Component
	}{
		{
			name:     "Existing component",
			ref:      "root",
			expected: &cyclonedx.Component{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
		},
		{
			name:     "Another existing component",
			ref:      "child",
			expected: &cyclonedx.Component{BOMRef: "child", Type: cyclonedx.ComponentTypeLibrary, Name: "Child"},
		},
		{
			name:     "Missing ref returns nil",
			ref:      "nonexistent",
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := idx.GetComponent(tt.ref)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestBOMIndex_GetParents(t *testing.T) {
	bom := &cyclonedx.BOM{
		Components: &[]cyclonedx.Component{
			{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
			{BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "A"},
			{BOMRef: "b", Type: cyclonedx.ComponentTypeLibrary, Name: "B"},
			{BOMRef: "shared", Type: cyclonedx.ComponentTypeLibrary, Name: "Shared"},
		},
		Dependencies: &[]cyclonedx.Dependency{
			{Ref: "root", Dependencies: &[]string{"a", "b"}},
			{Ref: "a", Dependencies: &[]string{"shared"}},
			{Ref: "b", Dependencies: &[]string{"shared"}},
		},
	}
	idx := NewBOMIndex(bom, true)

	tests := []struct {
		name     string
		ref      string
		expected []*cyclonedx.Component
	}{
		{
			name: "Single parent",
			ref:  "a",
			expected: []*cyclonedx.Component{
				{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root"},
			},
		},
		{
			name: "Multiple parents - diamond",
			ref:  "shared",
			expected: []*cyclonedx.Component{
				{BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "A"},
				{BOMRef: "b", Type: cyclonedx.ComponentTypeLibrary, Name: "B"},
			},
		},
		{
			name:     "Root has no parents",
			ref:      "root",
			expected: nil,
		},
		{
			name:     "Nonexistent ref returns nil",
			ref:      "nonexistent",
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := idx.GetParents(tt.ref)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestGetRootDependenciesEntries(t *testing.T) {
	tests := []struct {
		name     string
		bom      *cyclonedx.BOM
		skipRoot bool
		expected []cyclonedx.Dependency
	}{
		{
			name: "Empty BOM",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "file-root",
						Type:   cyclonedx.ComponentTypeFile,
					},
				},
			},
			expected: []cyclonedx.Dependency{},
		},
		{
			name: "No components",
			bom: &cyclonedx.BOM{
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"dep1"}},
				},
			},
			expected: []cyclonedx.Dependency{},
		},
		{
			name: "BuildInfo - Single root dependency",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
					{BOMRef: "dep2", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 2"},
					{BOMRef: "dep3", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}},
					{Ref: "dep2", Dependencies: &[]string{"dep3", "dep4"}},
					{Ref: "dep4", Dependencies: &[]string{"dep5"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}}},
		},
		{
			name: "XrayLib - Single root dependency",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "file-root",
						Type:   cyclonedx.ComponentTypeFile,
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
					{BOMRef: "dep2", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 2"},
					{BOMRef: "dep3", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "file-root", Dependencies: &[]string{"root"}},
					{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}},
					{Ref: "dep2", Dependencies: &[]string{"dep3", "dep4"}},
					{Ref: "dep4", Dependencies: &[]string{"dep5"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}}},
		},
		{
			name: "BuildInfo - Multiple root dependencies",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component"},
					{BOMRef: "root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Root Component 2"},
					{BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
					{BOMRef: "dep2", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 2"},
					{BOMRef: "dep3", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 3"},
					{BOMRef: "dep4", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 4"},
					{BOMRef: "dep5", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 5"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}},
					{Ref: "dep2", Dependencies: &[]string{"dep3", "dep4"}},
					{Ref: "root2", Dependencies: &[]string{"dep4", "dep5"}},
					{Ref: "dep4", Dependencies: &[]string{"dep5"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{
				{Ref: "root", Dependencies: &[]string{"dep1", "dep2", "dep3"}},
				{Ref: "root2", Dependencies: &[]string{"dep4", "dep5"}},
			},
		},
		{
			name: "BuildInfo - generic root with skipDefaultRoot=true",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "pkg:generic/root", Type: cyclonedx.ComponentTypeLibrary, Name: "Generic Root"},
					{BOMRef: "actual_root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root 1"},
					{BOMRef: "actual_root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Actual Root 2"},
					{BOMRef: "dep1", Type: cyclonedx.ComponentTypeLibrary, Name: "Dep 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "pkg:generic/root", Dependencies: &[]string{"actual_root1", "actual_root2"}},
					{Ref: "actual_root1", Dependencies: &[]string{"dep1"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{
				{Ref: "actual_root1", Dependencies: &[]string{"dep1"}},
				{Ref: "actual_root2"},
				{Ref: "pkg:generic/root", Dependencies: &[]string{"actual_root1", "actual_root2"}},
			},
		},
		{
			name: "BuildInfo - generic root with skipDefaultRoot=false",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "pkg:generic/root", Type: cyclonedx.ComponentTypeLibrary, Name: "Generic Root"},
					{BOMRef: "not_actual_root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Not Actual Root 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "pkg:generic/root", Dependencies: &[]string{"not_actual_root1"}},
					{Ref: "not_actual_root1", Dependencies: &[]string{}},
				},
			},
			skipRoot: false,
			expected: []cyclonedx.Dependency{
				{Ref: "pkg:generic/root", Dependencies: &[]string{"not_actual_root1"}},
			},
		},
		{
			name: "XrayLib - Multiple root dependencies",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "metadata:comp",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Project Root",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "metadata:comp", Type: cyclonedx.ComponentTypeFile, Name: "Project Root"},
					{BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 1"},
					{BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 2"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "metadata:comp", Dependencies: &[]string{"lib1", "lib2"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{{Ref: "lib1"}, {Ref: "lib2"}},
		},
		{
			name: "No root found - fallback to library components",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "lib1", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 1"},
					{BOMRef: "lib2", Type: cyclonedx.ComponentTypeLibrary, Name: "Library 2"},
					{BOMRef: "file1", Type: cyclonedx.ComponentTypeFile, Name: "File 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{
				{Ref: "lib1"},
				{Ref: "lib2"},
			},
		},
		{
			name: "XrayLib - Circular dependencies",
			bom: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						BOMRef: "metadata:comp",
						Type:   cyclonedx.ComponentTypeFile,
						Name:   "Project Root",
					},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
					{BOMRef: "comp3", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "metadata:comp", Dependencies: &[]string{"comp2"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2"}},
					{Ref: "comp2", Dependencies: &[]string{"comp3"}},
					{Ref: "comp3", Dependencies: &[]string{"comp1"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{{Ref: "comp2", Dependencies: &[]string{"comp3"}}},
		},
		{
			name: "BuildInfo - Circular dependencies - no clear root",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "comp1", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 1"},
					{BOMRef: "comp2", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 2"},
					{BOMRef: "comp3", Type: cyclonedx.ComponentTypeLibrary, Name: "Component 3"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "comp1", Dependencies: &[]string{"comp2"}},
					{Ref: "comp2", Dependencies: &[]string{"comp3"}},
					{Ref: "comp3", Dependencies: &[]string{"comp1"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{}, // All components are in dependedRefs, none becomes root
		},
		{
			name: "BuildInfo - fallback scenario - only standalone components",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "standalone1", Type: cyclonedx.ComponentTypeLibrary, Name: "Standalone Library 1"},
					{BOMRef: "standalone2", Type: cyclonedx.ComponentTypeLibrary, Name: "Standalone Library 2"},
					{BOMRef: "file1", Type: cyclonedx.ComponentTypeFile, Name: "File Component"},
				},
				Dependencies: &[]cyclonedx.Dependency{}, // No dependencies, so fallback applies
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{
				{Ref: "standalone1"},
				{Ref: "standalone2"},
				// file1 is not included because it's not a library type
			},
		},
		{
			name: "Multiple roots with jfrog:dependency:type property",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root1", Type: cyclonedx.ComponentTypeLibrary, Name: "Root 1", Properties: &[]cyclonedx.Property{{Name: JfrogRelationProperty, Value: string(RootRelation)}}},
					{BOMRef: "root2", Type: cyclonedx.ComponentTypeLibrary, Name: "Root 2", Properties: &[]cyclonedx.Property{{Name: JfrogRelationProperty, Value: string(RootRelation)}}},
					{BOMRef: "direct1", Type: cyclonedx.ComponentTypeLibrary, Name: "Direct 1", Properties: &[]cyclonedx.Property{{Name: JfrogRelationProperty, Value: string(DirectRelation)}}},
					{BOMRef: "trans1", Type: cyclonedx.ComponentTypeLibrary, Name: "Transitive 1"},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root1", Dependencies: &[]string{"root2"}},
					{Ref: "root2", Dependencies: &[]string{"direct1"}},
					{Ref: "direct1", Dependencies: &[]string{"trans1"}},
				},
			},
			skipRoot: true,
			expected: []cyclonedx.Dependency{
				{Ref: "root1", Dependencies: &[]string{"root2"}},
				{Ref: "root2", Dependencies: &[]string{"direct1"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetRootDependenciesEntries(tt.bom, tt.skipRoot)
			assert.ElementsMatch(t, tt.expected, result, "Expected root dependencies do not match")
		})
	}
}

func TestScanLicenseToCycloneDx(t *testing.T) {
	tests := []struct {
		name     string
		key      string
		license  string
		expected cyclonedx.License
	}{
		{name: "prefer key as id", key: "Apache-2.0", license: "Apache License 2.0", expected: cyclonedx.License{ID: "Apache-2.0"}},
		{name: "fallback to name", key: "", license: "Apache-2.0", expected: cyclonedx.License{Name: "Apache-2.0"}},
		{name: "custom license ref is not an id", key: "LicenseRef-jfrog-x11-dec1", license: "", expected: cyclonedx.License{Name: "LicenseRef-jfrog-x11-dec1"}},
		{name: "custom license ref keeps the key over the name", key: "LicenseRef-jfrog-x11-dec1", license: "X11 DEC1", expected: cyclonedx.License{Name: "LicenseRef-jfrog-x11-dec1"}},
		{name: "document ref is not an id", key: "DocumentRef-other:LicenseRef-x", license: "", expected: cyclonedx.License{Name: "DocumentRef-other:LicenseRef-x"}},
		{name: "unknown is not an id", key: "Unknown", license: "Unknown", expected: cyclonedx.License{Name: "Unknown"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, *ScanLicenseToCycloneDx(tt.key, tt.license))
		})
	}
}

func TestAttachLicenseToComponent(t *testing.T) {
	tests := []struct {
		name     string
		startLic []*cyclonedx.LicenseChoice
		license  cyclonedx.LicenseChoice
		expected []string
	}{
		{
			name:     "Add new license",
			startLic: nil,
			license:  cyclonedx.LicenseChoice{License: &cyclonedx.License{ID: "MIT"}},
			expected: []string{"MIT"},
		},
		{
			name:     "Add duplicate license",
			startLic: []*cyclonedx.LicenseChoice{{License: &cyclonedx.License{ID: "MIT"}}},
			license:  cyclonedx.LicenseChoice{License: &cyclonedx.License{ID: "MIT"}},
			expected: []string{"MIT"},
		},
		{
			name:     "Add second license",
			startLic: []*cyclonedx.LicenseChoice{{License: &cyclonedx.License{ID: "MIT"}}},
			license:  cyclonedx.LicenseChoice{License: &cyclonedx.License{ID: "Apache-2.0"}},
			expected: []string{"MIT", "Apache-2.0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comp := cyclonedx.Component{Name: "comp1"}
			if tt.startLic != nil {
				lics := cyclonedx.Licenses{}
				for _, l := range tt.startLic {
					lics = append(lics, *l)
				}
				comp.Licenses = &lics
			}
			AttachLicenseToComponent(&comp, tt.license)
			var got []string
			if comp.Licenses != nil {
				for _, l := range *comp.Licenses {
					got = append(got, l.License.ID)
				}
			}
			assert.ElementsMatch(t, tt.expected, got)
		})
	}
}

func TestCloneVulnerability_IsolatesAffectsMutation(t *testing.T) {
	original := cyclonedx.Vulnerability{
		BOMRef:  "CVE-TEST",
		Affects: &[]cyclonedx.Affects{{Ref: "pkg:maven/foo@1.0"}},
	}
	cloned := CloneVulnerability(original)
	require.NotSame(t, original.Affects, cloned.Affects)
	*cloned.Affects = append(*cloned.Affects, cyclonedx.Affects{Ref: "file:evidence"})
	assert.Len(t, *original.Affects, 1)
	assert.Len(t, *cloned.Affects, 2)
}

func TestCloneVulnerability_IsolatesAffectsRangeMutation(t *testing.T) {
	rng := []cyclonedx.AffectedVersions{{Version: "1.0", Status: cyclonedx.VulnerabilityStatusAffected}}
	original := cyclonedx.Vulnerability{
		Affects: &[]cyclonedx.Affects{{Ref: "pkg:maven/foo@1.0", Range: &rng}},
	}
	cloned := CloneVulnerability(original)
	require.NotSame(t, (*original.Affects)[0].Range, (*cloned.Affects)[0].Range)
	*(*cloned.Affects)[0].Range = append(*(*cloned.Affects)[0].Range, cyclonedx.AffectedVersions{
		Version: "2.0",
		Status:  cyclonedx.VulnerabilityStatusNotAffected,
	})
	assert.Len(t, *(*original.Affects)[0].Range, 1)
	assert.Len(t, *(*cloned.Affects)[0].Range, 2)
}

func TestCloneVulnerability_IsolatesPropertiesMutation(t *testing.T) {
	original := cyclonedx.Vulnerability{
		Properties: &[]cyclonedx.Property{{Name: "xray:severity", Value: "High"}},
	}
	cloned := CloneVulnerability(original)
	require.NotSame(t, original.Properties, cloned.Properties)
	*cloned.Properties = append(*cloned.Properties, cyclonedx.Property{Name: "added", Value: "true"})
	assert.Len(t, *original.Properties, 1)
	assert.Len(t, *cloned.Properties, 2)
}

func TestCloneVulnerability_IsolatesRatingsMutation(t *testing.T) {
	original := cyclonedx.Vulnerability{
		Ratings: &[]cyclonedx.VulnerabilityRating{{Severity: cyclonedx.SeverityHigh, Method: cyclonedx.ScoringMethodCVSSv3}},
	}
	cloned := CloneVulnerability(original)
	require.NotSame(t, original.Ratings, cloned.Ratings)
	*cloned.Ratings = append(*cloned.Ratings, cyclonedx.VulnerabilityRating{Severity: cyclonedx.SeverityLow})
	assert.Len(t, *original.Ratings, 1)
	assert.Len(t, *cloned.Ratings, 2)
}

func TestCloneVulnerability_PreservesScalarFields(t *testing.T) {
	original := cyclonedx.Vulnerability{
		BOMRef:      "CVE-2024-1",
		ID:          "CVE-2024-1",
		Description: "test description",
	}
	cloned := CloneVulnerability(original)
	assert.Equal(t, original.BOMRef, cloned.BOMRef)
	assert.Equal(t, original.ID, cloned.ID)
	assert.Equal(t, original.Description, cloned.Description)
	assert.Nil(t, cloned.Affects)
	assert.Nil(t, cloned.Properties)
	assert.Nil(t, cloned.Ratings)
}

func TestCloneVulnerability_NilSlices(t *testing.T) {
	original := cyclonedx.Vulnerability{BOMRef: "CVE-EMPTY"}
	cloned := CloneVulnerability(original)
	assert.Equal(t, original.BOMRef, cloned.BOMRef)
	assert.Nil(t, cloned.Affects)
	assert.Nil(t, cloned.Properties)
	assert.Nil(t, cloned.Ratings)
}

func TestAttachComponentAffectsAndHasImpactedAffects(t *testing.T) {
	tests := []struct {
		name      string
		startA    *[]cyclonedx.Affects
		comp      cyclonedx.Component
		expectedN int
		expectedB bool
	}{
		{
			name:      "Add new affect",
			startA:    nil,
			comp:      cyclonedx.Component{BOMRef: "comp1"},
			expectedN: 1,
			expectedB: true,
		},
		{
			name:      "Add duplicate affect",
			startA:    &[]cyclonedx.Affects{{Ref: "comp1"}},
			comp:      cyclonedx.Component{BOMRef: "comp1"},
			expectedN: 1,
			expectedB: true,
		},
		{
			name:      "Add second affect",
			startA:    &[]cyclonedx.Affects{{Ref: "comp1"}},
			comp:      cyclonedx.Component{BOMRef: "comp2"},
			expectedN: 2,
			expectedB: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vuln := &cyclonedx.Vulnerability{ID: "VULN-1", Affects: tt.startA}
			AttachComponentAffects(vuln, tt.comp, func(c cyclonedx.Component) cyclonedx.Affects {
				return cyclonedx.Affects{Ref: c.BOMRef}
			})
			assert.Equal(t, tt.expectedN, len(*vuln.Affects))
			assert.Equal(t, tt.expectedB, HasImpactedAffects(*vuln, tt.comp))
		})
	}
}

func TestCreateScaImpactedAffects(t *testing.T) {
	tests := []struct {
		name          string
		comp          cyclonedx.Component
		fixed         []string
		expAffected   string
		expNotAffect1 string
		expNotAffect2 string
	}{
		{
			name:          "Maven with 2 fixed",
			comp:          cyclonedx.Component{BOMRef: "comp1", PackageURL: "pkg:maven/group/artifact@1.2.3"},
			fixed:         []string{"2.0.0", "3.0.0"},
			expAffected:   "1.2.3",
			expNotAffect1: "2.0.0",
			expNotAffect2: "3.0.0",
		},
		{
			name:        "No fixed",
			comp:        cyclonedx.Component{BOMRef: "comp2", PackageURL: "pkg:docker/library/nginx@1.0.0"},
			fixed:       nil,
			expAffected: "1.0.0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			affect := CreateScaImpactedAffects(tt.comp, tt.fixed)
			assert.Equal(t, tt.comp.BOMRef, affect.Ref)
			assert.NotNil(t, affect.Range)
			assert.Equal(t, tt.expAffected, (*affect.Range)[0].Version)
			assert.Equal(t, cyclonedx.VulnerabilityStatusAffected, (*affect.Range)[0].Status)
			if len(tt.fixed) > 0 {
				assert.Equal(t, tt.expNotAffect1, (*affect.Range)[1].Version)
				assert.Equal(t, cyclonedx.VulnerabilityStatusNotAffected, (*affect.Range)[1].Status)
				assert.Equal(t, tt.expNotAffect2, (*affect.Range)[2].Version)
			}
		})
	}
}

func TestGetOrCreateScaIssue(t *testing.T) {
	tests := []struct {
		name   string
		params CdxVulnerabilityParams
		id     string
	}{
		{
			name:   "Create new issue",
			params: CdxVulnerabilityParams{Ref: "comp1", ID: "VULN-1", Details: "details", Description: "desc", Service: &cyclonedx.Service{Name: "svc"}, CWE: []string{"CWE-79"}, References: []string{"https://ref"}, Ratings: []cyclonedx.VulnerabilityRating{{Severity: cyclonedx.SeverityHigh}}},
			id:     "VULN-1",
		},
		{
			name:   "Create another issue",
			params: CdxVulnerabilityParams{Ref: "comp2", ID: "VULN-2", Details: "d2", Description: "desc2", Service: &cyclonedx.Service{Name: "svc2"}, CWE: []string{"CWE-89"}, References: []string{"https://ref2"}, Ratings: []cyclonedx.VulnerabilityRating{{Severity: cyclonedx.SeverityCritical}}},
			id:     "VULN-2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bom := cyclonedx.NewBOM()
			vuln := GetOrCreateScaIssue(bom, tt.params)
			assert.NotNil(t, vuln)
			assert.Equal(t, tt.id, vuln.ID)
			// Should return same vuln if called again
			vuln2 := GetOrCreateScaIssue(bom, tt.params)
			assert.Equal(t, vuln, vuln2)
		})
	}
}

func TestSearchVulnerabilityByRef(t *testing.T) {
	tests := []struct {
		name      string
		params    []CdxVulnerabilityParams
		searchRef string
		exists    bool
	}{
		{
			name: "Find existing vuln",
			params: []CdxVulnerabilityParams{
				{Ref: "VULN-1", ID: "VULN-1-ID"},
				{Ref: "VULN-2", ID: "VULN-2-ID"},
			},
			searchRef: "VULN-2",
			exists:    true,
		},
		{
			name: "Not found vuln",
			params: []CdxVulnerabilityParams{
				{Ref: "VULN-1", ID: "VULN-1-ID"},
			},
			searchRef: "VULN-3",
			exists:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bom := cyclonedx.NewBOM()
			for _, p := range tt.params {
				GetOrCreateScaIssue(bom, p)
			}
			found := SearchVulnerabilityByRef(bom, tt.searchRef)
			if tt.exists {
				if assert.NotNil(t, found) {
					assert.Equal(t, tt.searchRef, found.BOMRef)
				}
			} else {
				assert.Nil(t, found)
			}
		})
	}
}

func TestCreateBaseVulnerability(t *testing.T) {
	tests := []struct {
		name   string
		params CdxVulnerabilityParams
		expID  string
		expSvc string
		expCWE []int
		expSev cyclonedx.Severity
		expRef string
	}{
		{
			name:   "Critical vuln",
			params: CdxVulnerabilityParams{Ref: "comp1", ID: "VULN-2", Details: "details2", Description: "desc2", Service: &cyclonedx.Service{Name: "svc2"}, CWE: []string{"CWE-89"}, References: []string{"https://ref2"}, Ratings: []cyclonedx.VulnerabilityRating{{Severity: cyclonedx.SeverityCritical}}},
			expID:  "VULN-2",
			expSvc: "svc2",
			expCWE: []int{89},
			expSev: cyclonedx.SeverityCritical,
			expRef: "https://ref2",
		},
		{
			name:   "No CWE vuln",
			params: CdxVulnerabilityParams{Ref: "comp2", ID: "VULN-3", Details: "d3", Description: "desc3", Service: &cyclonedx.Service{Name: "svc3"}, References: []string{"https://ref3"}, Ratings: []cyclonedx.VulnerabilityRating{{Severity: cyclonedx.SeverityLow}}},
			expID:  "VULN-3",
			expSvc: "svc3",
			expSev: cyclonedx.SeverityLow,
			expRef: "https://ref3",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vuln := CreateBaseVulnerability(tt.params)
			assert.Equal(t, tt.expID, vuln.ID)
			if vuln.Source != nil {
				assert.Equal(t, tt.expSvc, vuln.Source.Name)
			}
			if len(tt.expCWE) > 0 {
				assert.NotNil(t, vuln.CWEs)
				assert.ElementsMatch(t, *vuln.CWEs, tt.expCWE)
			} else {
				assert.Nil(t, vuln.CWEs)
			}
			if vuln.Ratings != nil {
				assert.Equal(t, tt.expSev, (*vuln.Ratings)[0].Severity)
			}
			if vuln.References != nil {
				assert.Equal(t, tt.expRef, (*vuln.References)[0].Source.URL)
			}
		})
	}
}

func TestUpdateOrAppendVulnerabilitiesRatingsAndSearchRating(t *testing.T) {
	vulnerability := &cyclonedx.Vulnerability{
		Ratings: &[]cyclonedx.VulnerabilityRating{
			{Severity: cyclonedx.SeverityHigh, Method: cyclonedx.ScoringMethodCVSSv3},
			{Severity: cyclonedx.SeverityMedium, Method: cyclonedx.ScoringMethodCVSSv2},
		},
	}
	tests := []struct {
		name   string
		rating cyclonedx.VulnerabilityRating
		isNew  bool
	}{
		{
			name:   "Update existing",
			rating: cyclonedx.VulnerabilityRating{Severity: cyclonedx.SeverityLow, Method: cyclonedx.ScoringMethodCVSSv3},
		},
		{
			name:   "Add new rating",
			rating: cyclonedx.VulnerabilityRating{Severity: cyclonedx.SeverityCritical, Method: cyclonedx.ScoringMethodCVSSv4, Source: &cyclonedx.Source{Name: "New Source"}},
			isNew:  true,
		},
		{
			name:   "Add new source, same method",
			rating: cyclonedx.VulnerabilityRating{Severity: cyclonedx.SeverityCritical, Method: cyclonedx.ScoringMethodCVSSv3, Source: &cyclonedx.Source{Name: "New Source"}},
			isNew:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.isNew {
				assert.Nil(t, SearchRating(vulnerability.Ratings, tt.rating.Method, tt.rating.Source), "Rating should not be found before update")
			} else {
				existing := SearchRating(vulnerability.Ratings, tt.rating.Method, tt.rating.Source)
				assert.NotNil(t, existing, "Rating should be found before update")
				assert.NotEqual(t, tt.rating, existing, "Rating should not match before update")
			}
			updateOrAppendVulnerabilitiesRatings(vulnerability, tt.rating)
			actual := SearchRating(vulnerability.Ratings, tt.rating.Method, tt.rating.Source)
			assert.NotNil(t, actual, "Rating should not be found before update")
			assert.Equal(t, tt.rating, *actual, "Rating should match after update")
		})
	}
}

func TestExclude(t *testing.T) {
	bom := cyclonedx.NewBOM()
	bom.Components = &[]cyclonedx.Component{
		{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
		{BOMRef: "comp1", PackageURL: "pkg:comp1", Type: cyclonedx.ComponentTypeLibrary},
		{BOMRef: "comp2", PackageURL: "pkg:comp2", Type: cyclonedx.ComponentTypeLibrary},
		{BOMRef: "comp3", PackageURL: "pkg:comp3", Type: cyclonedx.ComponentTypeLibrary},
	}
	bom.Dependencies = &[]cyclonedx.Dependency{
		{Ref: "root", Dependencies: &[]string{"comp1", "comp3"}},
		{Ref: "comp1", Dependencies: &[]string{"comp2", "comp3"}},
	}
	tests := []struct {
		name     string
		bom      cyclonedx.BOM
		exclude  []cyclonedx.Component
		expected *cyclonedx.BOM
	}{
		{
			name:    "Exclude from empty BOM",
			exclude: []cyclonedx.Component{{BOMRef: "exclude-me"}},
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{},
			},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{},
			},
		},
		{
			name:    "Do not exclude different string",
			exclude: []cyclonedx.Component{{BOMRef: "exclude-me"}},
			bom:     *bom,
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp1", PackageURL: "pkg:comp1", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp2", PackageURL: "pkg:comp2", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp3", PackageURL: "pkg:comp3", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1", "comp3"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2", "comp3"}},
				},
			},
		},
		{
			// comp1 is matched (unchanged), but comp2 and comp3 are not independently confirmed unchanged,
			// so comp1 must not be dropped wholesale - doing so would silently hide them if either were
			// actually new or changed. Nothing is excluded here.
			name:    "Exclude does not remove a matched component with unmatched children",
			exclude: []cyclonedx.Component{{BOMRef: "comp1", PackageURL: "pkg:comp1"}},
			bom:     *bom,
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp1", PackageURL: "pkg:comp1", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp2", PackageURL: "pkg:comp2", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp3", PackageURL: "pkg:comp3", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1", "comp3"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2", "comp3"}},
				},
			},
		},
		{
			name:    "Exclude single component existing both directly and transitively",
			exclude: []cyclonedx.Component{{BOMRef: "comp3", PackageURL: "pkg:comp3"}},
			bom:     *bom,
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp1", PackageURL: "pkg:comp1", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp2", PackageURL: "pkg:comp2", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
					{Ref: "comp1", Dependencies: &[]string{"comp2"}},
				},
			},
		},
		{
			name:    "Exclude multiple components",
			exclude: []cyclonedx.Component{{BOMRef: "comp2", PackageURL: "pkg:comp2"}, {BOMRef: "comp3", PackageURL: "pkg:comp3"}, {BOMRef: "exclude-me", PackageURL: "pkg:exclude-me"}},
			bom:     *bom,
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp1", PackageURL: "pkg:comp1", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1"}},
				},
			},
		},
		{
			// comp1 is a leaf, so a successful hash-insensitive match removes it outright; comp2 is never
			// in the exclude list and must survive untouched, proving the match is scoped to comp1 alone.
			name: "Exclude by same name+version while ignoring hash",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp1", PackageURL: "pkg:npm/comp1@1.0.0?hash=4321", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp2", PackageURL: "pkg:npm/comp2@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp1", "comp2"}},
				},
			},
			// Exclude the same name+version, with a hash that should be ignored
			exclude: []cyclonedx.Component{{BOMRef: "comp1", PackageURL: "pkg:npm/comp1@1.0.0?hash=1234"}},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "comp2", PackageURL: "pkg:npm/comp2@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"comp2"}},
				},
			},
		},
		{
			name: "Exclude all transitive deps of root component - no cascade removal",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "flask", PackageURL: "pkg:pypi/flask@0.12", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "jinja2", PackageURL: "pkg:pypi/jinja2@2.10", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "werkzeug", PackageURL: "pkg:pypi/werkzeug@0.14", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "click", PackageURL: "pkg:pypi/click@6.7", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "markupsafe", PackageURL: "pkg:pypi/markupsafe@1.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "flask", Dependencies: &[]string{"jinja2", "werkzeug", "click"}},
					{Ref: "jinja2", Dependencies: &[]string{"markupsafe"}},
				},
			},
			exclude: []cyclonedx.Component{
				{PackageURL: "pkg:pypi/jinja2@2.10"},
				{PackageURL: "pkg:pypi/werkzeug@0.14"},
				{PackageURL: "pkg:pypi/click@6.7"},
				{PackageURL: "pkg:pypi/markupsafe@1.0"},
			},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "flask", PackageURL: "pkg:pypi/flask@0.12", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{},
			},
		},
		{
			name: "Exclude unchanged root with a surviving child - root kept with its original data",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "dep1", PackageURL: "pkg:npm/dep1@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "web", Dependencies: &[]string{"dep1"}},
				},
			},
			// dep1 is not in target, so web must stay as its anchor
			exclude: []cyclonedx.Component{{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0"}},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "dep1", PackageURL: "pkg:npm/dep1@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "web", Dependencies: &[]string{"dep1"}},
				},
			},
		},
		{
			name: "Exclude fully unchanged root (no surviving children) - root excluded entirely",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "dep1", PackageURL: "pkg:npm/dep1@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "web", Dependencies: &[]string{"dep1"}},
				},
			},
			exclude: []cyclonedx.Component{
				{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0"},
				{BOMRef: "dep1", PackageURL: "pkg:npm/dep1@1.0.0"},
			},
			expected: &cyclonedx.BOM{
				Components:   &[]cyclonedx.Component{},
				Dependencies: &[]cyclonedx.Dependency{},
			},
		},
		{
			// Metadata.Component is the Xray-Lib-Plugin wrapper: GetRootDependenciesEntries treats every
			// one of its dependsOn children as a root (see TestGetRootDependenciesEntries)
			// Purls carry a ?hash= qualifier, as the real Xray-Lib Plugin output does.
			name: "Exclude fully unchanged roots under a Metadata.Component wrapper",
			bom: cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{BOMRef: "file-root", Type: cyclonedx.ComponentTypeFile},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "api", PackageURL: "pkg:npm/api@1.0.0?hash=98d521d8", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "ISC"}}}},
					{BOMRef: "lodash", PackageURL: "pkg:npm/lodash@4.17.21?hash=ab0bf448", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0?hash=4af913d9", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "ms", PackageURL: "pkg:npm/ms@2.1.3?hash=d485e609", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "file-root", Dependencies: &[]string{"api", "web"}},
					{Ref: "api", Dependencies: &[]string{"lodash"}},
					{Ref: "web", Dependencies: &[]string{"ms"}},
				},
			},
			// Same name+version, different hash than the source - still an unchanged match
			exclude: []cyclonedx.Component{
				{BOMRef: "api", PackageURL: "pkg:npm/api@1.0.0?hash=00000000"},
				{BOMRef: "lodash", PackageURL: "pkg:npm/lodash@4.17.21?hash=00000000"},
				{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0?hash=00000000"},
				{BOMRef: "ms", PackageURL: "pkg:npm/ms@2.1.3?hash=00000000"},
			},
			expected: &cyclonedx.BOM{
				Components:   &[]cyclonedx.Component{},
				Dependencies: &[]cyclonedx.Dependency{},
			},
		},
		{
			// app is itself a root that depends on another root, lib. Excluding app before lib empties
			// app's own dependsOn, but app must not be kept just because it was checked before lib was
			// removed - the exclusion pass must cascade until nothing more becomes childless.
			name: "Exclude cascades when an unchanged root depends on another unchanged root",
			bom: cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{BOMRef: "file-root", Type: cyclonedx.ComponentTypeFile},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "app", PackageURL: "pkg:npm/app@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "lib", PackageURL: "pkg:npm/lib@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "ISC"}}}},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "file-root", Dependencies: &[]string{"app", "lib"}},
					{Ref: "app", Dependencies: &[]string{"lib"}},
					{Ref: "lib", Dependencies: &[]string{}},
				},
			},
			// app is listed first, before its own dependency lib is processed
			exclude: []cyclonedx.Component{
				{BOMRef: "app", PackageURL: "pkg:npm/app@1.0.0"},
				{BOMRef: "lib", PackageURL: "pkg:npm/lib@1.0.0"},
			},
			expected: &cyclonedx.BOM{
				Components:   &[]cyclonedx.Component{},
				Dependencies: &[]cyclonedx.Dependency{},
			},
		},
		{
			name: "Exclude mixed roots under a wrapper - one kept with a surviving child, one dropped",
			bom: cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{BOMRef: "file-root", Type: cyclonedx.ComponentTypeFile},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "keep", PackageURL: "pkg:npm/keep@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "newchild", PackageURL: "pkg:npm/newchild@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "drop", PackageURL: "pkg:npm/drop@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "ISC"}}}},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "file-root", Dependencies: &[]string{"keep", "drop"}},
					{Ref: "keep", Dependencies: &[]string{"newchild"}},
				},
			},
			// newchild is new (not in target), so it is not excluded, and keep must stay as its anchor
			exclude: []cyclonedx.Component{
				{BOMRef: "keep", PackageURL: "pkg:npm/keep@1.0.0"},
				{BOMRef: "drop", PackageURL: "pkg:npm/drop@1.0.0"},
			},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "keep", PackageURL: "pkg:npm/keep@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "newchild", PackageURL: "pkg:npm/newchild@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "file-root", Dependencies: &[]string{"keep"}},
					{Ref: "keep", Dependencies: &[]string{"newchild"}},
				},
			},
		},
		{
			// A component with no dependencies of its own is written with no Dependencies entry at all -
			// a dependency-free root must still be excluded when unchanged, not skipped by a bom-wide guard
			name: "Exclude unchanged root when the BOM has no dependency graph at all",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
				},
			},
			exclude: []cyclonedx.Component{{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0"}},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{},
			},
		},
		{
			name: "Do not exclude an unmatched component when the BOM has no dependency graph at all",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "newroot", PackageURL: "pkg:npm/newroot@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
			},
			exclude: []cyclonedx.Component{{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0"}},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "newroot", PackageURL: "pkg:npm/newroot@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
			},
		},
		{
			// root and mid are both unchanged, but leaf is new and has no dependency entry of its own (a
			// plain leaf). Excluding mid's whole entry wholesale would orphan leaf and silently drop it
			// from the scan - mid (and root above it) must stay, in full, as leaf's anchor.
			name: "Exclude keeps an unchanged chain when a new transitive leaf has no dependency entry",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", PackageURL: "pkg:npm/root@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "mid", PackageURL: "pkg:npm/mid@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "leaf", PackageURL: "pkg:npm/leaf@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"mid"}},
					{Ref: "mid", Dependencies: &[]string{"leaf"}},
				},
			},
			// leaf is absent - it is new, added by this PR
			exclude: []cyclonedx.Component{
				{BOMRef: "root", PackageURL: "pkg:npm/root@1.0.0"},
				{BOMRef: "mid", PackageURL: "pkg:npm/mid@1.0.0"},
			},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", PackageURL: "pkg:npm/root@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "mid", PackageURL: "pkg:npm/mid@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "leaf", PackageURL: "pkg:npm/leaf@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"mid"}},
					{Ref: "mid", Dependencies: &[]string{"leaf"}},
				},
			},
		},
		{
			// app and lib are unchanged roots that depend on each other, with no edge to anything new or
			// changed. Neither ever becomes "childless" on its own, so a single non-cyclic pass would keep
			// both forever; the whole closed pair must be recognized and excluded together.
			name: "Exclude removes a cycle of unchanged roots with no escaping edge",
			bom: cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{BOMRef: "file-root", Type: cyclonedx.ComponentTypeFile},
				},
				Components: &[]cyclonedx.Component{
					{BOMRef: "app", PackageURL: "pkg:npm/app@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "lib", PackageURL: "pkg:npm/lib@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "ISC"}}}},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "file-root", Dependencies: &[]string{"app", "lib"}},
					{Ref: "app", Dependencies: &[]string{"lib"}},
					{Ref: "lib", Dependencies: &[]string{"app"}},
				},
			},
			exclude: []cyclonedx.Component{
				{BOMRef: "app", PackageURL: "pkg:npm/app@1.0.0"},
				{BOMRef: "lib", PackageURL: "pkg:npm/lib@1.0.0"},
			},
			expected: &cyclonedx.BOM{
				Components:   &[]cyclonedx.Component{},
				Dependencies: &[]cyclonedx.Dependency{},
			},
		},
		{
			// web's version changed since the target (2.0.0 here vs. 1.0.0 in the exclude list), so it
			// never matches and must be left completely untouched, license and dependency included.
			name: "Exclude does not touch a root whose purl changed since the target",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@2.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "dep1", PackageURL: "pkg:npm/dep1@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "web", Dependencies: &[]string{"dep1"}},
				},
			},
			exclude: []cyclonedx.Component{{BOMRef: "web", PackageURL: "pkg:npm/web@1.0.0"}},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "web", PackageURL: "pkg:npm/web@2.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "dep1", PackageURL: "pkg:npm/dep1@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "web", Dependencies: &[]string{"dep1"}},
				},
			},
		},
		{
			// outer is unchanged, but its child inner's purl changed since the target (2.0.0 vs. the
			// 1.0.0 passed in the exclude list), so inner never matches either. outer must stay to anchor
			// the changed inner, and inner itself is untouched since it was never a match in the first place.
			name: "Exclude keeps an unchanged root whose child root's purl changed",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "outer", PackageURL: "pkg:npm/outer@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "inner", PackageURL: "pkg:npm/inner@2.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "ISC"}}}},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "outer", Dependencies: &[]string{"inner"}},
				},
			},
			exclude: []cyclonedx.Component{
				{BOMRef: "outer", PackageURL: "pkg:npm/outer@1.0.0"},
				{BOMRef: "inner", PackageURL: "pkg:npm/inner@1.0.0"},
			},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "outer", PackageURL: "pkg:npm/outer@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
					{BOMRef: "inner", PackageURL: "pkg:npm/inner@2.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "ISC"}}}},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "outer", Dependencies: &[]string{"inner"}},
				},
			},
		},
		{
			// a and b share a normalized purl (same name+version, different hash) but are distinct bom-refs.
			// a is a leaf and must be excluded; b has a new child (leaf) and must not be, even though
			// matching by purl alone would conflate the two.
			name: "Exclude does not conflate two components that share a normalized purl",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "a", PackageURL: "pkg:npm/same@1.0.0?hash=aaa", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "b", PackageURL: "pkg:npm/same@1.0.0?hash=bbb", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "leaf", PackageURL: "pkg:npm/leaf@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "b", Dependencies: &[]string{"leaf"}},
				},
			},
			exclude: []cyclonedx.Component{{BOMRef: "same", PackageURL: "pkg:npm/same@1.0.0?hash=ccc"}},
			expected: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "b", PackageURL: "pkg:npm/same@1.0.0?hash=bbb", Type: cyclonedx.ComponentTypeLibrary},
					{BOMRef: "leaf", PackageURL: "pkg:npm/leaf@1.0.0", Type: cyclonedx.ComponentTypeLibrary},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "b", Dependencies: &[]string{"leaf"}},
				},
			},
		},
		{
			// root's only child, missing-ref, does not resolve to any real component (a dangling or
			// malformed dependsOn entry). It must not count as a real/changed descendant, so root - with
			// nothing actually new beneath it - is still excluded.
			name: "Exclude treats a dependsOn ref that resolves to no component as no signal",
			bom: cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{BOMRef: "root", PackageURL: "pkg:npm/root@1.0.0", Type: cyclonedx.ComponentTypeLibrary, Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: "MIT"}}}},
				},
				Dependencies: &[]cyclonedx.Dependency{
					{Ref: "root", Dependencies: &[]string{"missing-ref"}},
				},
			},
			exclude: []cyclonedx.Component{{BOMRef: "root", PackageURL: "pkg:npm/root@1.0.0"}},
			expected: &cyclonedx.BOM{
				Components:   &[]cyclonedx.Component{},
				Dependencies: &[]cyclonedx.Dependency{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Exclude(tt.bom, tt.exclude...)
			if tt.expected.Components == nil {
				assert.Nil(t, result.Components, "Expected components to be nil after exclusion")
				assert.Nil(t, result.Dependencies, "Expected dependencies to be nil after exclusion")
				return
			} else if len(*tt.expected.Components) == 0 {
				assert.NotNil(t, result.Components, "Expected components to not be nil after exclusion")
				assert.Len(t, *result.Components, 0, "Expected components to be empty after exclusion")
				if tt.bom.Dependencies == nil {
					assert.Nil(t, result.Dependencies, "Expected dependencies to be nil after exclusion")
				} else {
					assert.NotNil(t, result.Dependencies, "Expected dependencies to not be nil after exclusion")
					assert.Len(t, *result.Dependencies, 0, "Expected dependencies to be empty after exclusion")
				}
				return
			}
			assert.ElementsMatch(t, *tt.expected.Components, *result.Components, "Expected exclude result does not match")

			if tt.bom.Dependencies == nil {
				assert.Nil(t, result.Dependencies, "Expected dependencies to be nil after exclusion")
			} else {
				assert.ElementsMatch(t, *tt.expected.Dependencies, *result.Dependencies, "Expected exclude dependencies do not match")
			}
		})
	}
}

func TestExtractPackageVersionKeys(t *testing.T) {
	tests := []struct {
		name     string
		bom      *cyclonedx.BOM
		expected []xrayutils.PackageVersionKey
	}{
		{
			name:     "Nil bom",
			bom:      nil,
			expected: nil,
		},
		{
			name:     "No components",
			bom:      &cyclonedx.BOM{},
			expected: nil,
		},
		{
			name: "Components with and without a purl, namespaced and non-namespaced",
			bom: &cyclonedx.BOM{
				Components: &[]cyclonedx.Component{
					{Name: "lodash", Version: "4.17.21", PackageURL: "pkg:npm/lodash@4.17.21"},
					{Name: "core", Version: "1.0.0", PackageURL: "pkg:golang/github.com/jfrog/core@1.0.0"},
					{Name: "no-purl", Version: "1.0.0"},
				},
			},
			expected: []xrayutils.PackageVersionKey{
				{Type: "npm", Name: "lodash", Version: "4.17.21", Ecosystem: xrayutils.GenericEcosystem},
				{Type: "golang", Namespace: "github.com/jfrog", Name: "core", Version: "1.0.0", Ecosystem: xrayutils.GenericEcosystem},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, ExtractPackageVersionKeys(tt.bom))
		})
	}
}

func TestGetAdvisories(t *testing.T) {
	tests := []struct {
		name       string
		references []string
		expected   *[]cyclonedx.Advisory
	}{
		{name: "none", references: nil, expected: nil},
		{name: "only empty", references: []string{""}, expected: nil},
		{
			name:       "urls become advisories",
			references: []string{"https://example.com/a", "", "https://example.com/b"},
			expected:   &[]cyclonedx.Advisory{{URL: "https://example.com/a"}, {URL: "https://example.com/b"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, getAdvisories(tt.references))
		})
	}
}

func TestCreateBaseVulnerabilityWritesNoReferences(t *testing.T) {
	// CycloneDX requires id and source on every vulnerability reference; the
	// reference URLs carry no id, so they must not be written as references.
	vuln := CreateBaseVulnerability(CdxVulnerabilityParams{ID: "CVE-2024-0001", References: []string{"https://example.com/a"}})
	assert.Nil(t, vuln.References)
	assert.Equal(t, &[]cyclonedx.Advisory{{URL: "https://example.com/a"}}, vuln.Advisories)
}

func TestLicenseKey(t *testing.T) {
	tests := []struct {
		name     string
		license  *cyclonedx.License
		expected string
	}{
		{name: "nil", license: nil, expected: ""},
		{name: "spdx id", license: &cyclonedx.License{ID: "MIT"}, expected: "MIT"},
		{name: "custom ref kept as name", license: &cyclonedx.License{Name: "LicenseRef-jfrog-x11-dec1"}, expected: "LicenseRef-jfrog-x11-dec1"},
		{name: "free-text name has no key", license: &cyclonedx.License{Name: "Apache 2.0"}, expected: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, LicenseKey(tt.license))
		})
	}
	// Every key written by ScanLicenseToCycloneDx reads back unchanged.
	for _, key := range []string{"MIT", "Apache-2.0", "LicenseRef-jfrog-x11-dec1", "DocumentRef-a:LicenseRef-b", "Unknown"} {
		assert.Equal(t, key, LicenseKey(ScanLicenseToCycloneDx(key, "Some Name")), key)
	}
}
