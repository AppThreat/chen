## Traversing an atom

Traversal queries begin with `atom`, followed by a primary node type from the below list. The
list mirrors the starters of
[`NodeTypeStarters.scala`](https://github.com/AppThreat/chen/blob/main/semanticcpg/src/main/scala/io/shiftleft/semanticcpg/language/NodeTypeStarters.scala);
`atom.method.name("foo")` shows the two forms every starter has: bare, and filtering by name.

| Name             | Comment                                               |
| ---------------- | ----------------------------------------------------- |
| annotation       | Entire annotation                                     |
| argument         | All argument expressions, optionally filtered by code |
| call             | Call nodes                                            |
| comment          | Comment nodes                                         |
| configFile       | Configuration files                                   |
| controlStructure | All control structures                                |
| dependency       | Dependency nodes (the build's declared libraries)     |
| file             | File                                                  |
| identifier       | Identifier nodes                                      |
| imports          | Import nodes                                          |
| literal          | Literal nodes                                         |
| local            | Local variables                                       |
| member           | Members of a type declaration                         |
| metaData         | The metadata node (language, version, hashes)         |
| method           | Method nodes                                          |
| methodReturn     | A method's return node                                |
| methodRef        | Function references (method pointers)                 |
| namespace        | Namespaces                                            |
| namespaceBlock   | Namespace blocks                                      |
| parameter        | Method parameters                                     |
| ret              | Return statements                                     |
| tag              | Tag nodes                                             |
| templateDom      | The template DOM of a component (template frontends)  |
| typ              | Types                                                 |
| typeDecl         | Type declarations                                     |
| typeRef          | Type references                                       |
| ifBlock          | `if` control structures                               |
| elseBlock        | `else` control structures                             |
| forBlock         | `for` control structures                              |
| whileBlock       | `while` control structures                            |
| doBlock          | `do` control structures                               |
| switchBlock      | `switch` control structures                           |
| tryBlock         | `try` control structures                              |
| break            | `break` statements                                    |
| continue         | `continue` statements                                 |
| goto             | `goto` statements                                     |
| throws           | `throw` control structures                            |
| jumpTarget       | Jump targets (labels)                                 |

The starters `annotationLiteral`, `annotationParameter`, `cfgNode` and `declaration` existed in
earlier versions and are gone; read annotations through `annotation`, and any CFG node kind
through its own starter from the table.

Example:

```scala
// List all annotations in the atom
atom.annotation.l

// List all files in the atom
atom.file.l

// Show the annotation list as json
atom.annotation.toJson
```

## annotation steps

- argumentIndex(int)
- argumentName(pattern)
- code(pattern)
- name(pattern)
- fullName(pattern)

## call steps

- argumentIndex(int)
- argumentName(pattern)
- code(pattern)
- name(pattern)
- methodFullName(pattern)
- signature(pattern)
- typeFullName(pattern)

### call traversal

- argument - All argument nodes
- callee - All callee methods

## configFile steps

- name(string)
- content(string)

## file steps

- name(string)

## identifier steps

- argumentIndex(int)
- argumentName(pattern)
- code(pattern)
- name(pattern)
- typeFullName(pattern)

## import steps

- code(pattern)
- importedAs(string)
- importedEntity(string)
- isExplicit(boolean)
- isWildcard(boolean)

## literal steps

- argumentIndex(int)
- argumentName(pattern)
- code(pattern)
- typeFullName(pattern)

## local steps

- code(pattern)
- name(pattern)
- typeFullName(pattern)

## member traversal

- annotation - The member's annotations
- ref - Calls referencing the member

## method steps

- code(pattern)
- filename(pattern)
- name(pattern)
- fullName(pattern)
- isExternal(boolean)
- signature(pattern)

### method traversal

- parameter - All MethodParameterIn nodes of the given method.
- literal - All literal nodes in the method.
- caller - All callers of this method

## tag steps

- name(pattern)

## typeDecl steps

- code(pattern)
- filename(pattern)
- name(pattern)
- fullName(pattern)
- isExternal(boolean)

## typeRef steps

- argumentIndex(int)
- argumentName(pattern)
- code(pattern)
- typeFullName(pattern)

## Helper step methods

Step methods accepting an integer would have variations such as Gt, Gte, Lt, Lte and Not to support integer operations.

Example:

```scala
atom.annotation.argumentIndexGt(1).l
```

Step methods accepting a string would have variations such as Exact and Not.

Example:

```scala
atom.annotation.argumentNameNot("foo").l
```

## Chaining step methods

If a step method return an iterator of type node then the method calls could be chained.

Example:

Parameters of all methods with the name `foo`.

```scala
atom.method.name("foo").parameter.l
```
