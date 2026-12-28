# Writing new detection rules for the Sonar Cryptography Plugin

The Sonar Cryptography Plugin is designed with a modular architecture so that you can easily write new detection rules for cryptography assets.
Here, we explain in detail our powerful high-level syntax that you can use to define a detection rule in a few lines, independently of the programming language of the source code.
We then guide you to translate the findings of these rules into a standard representation in the domain of cryptography, which is used to create a CBOM.

> [!IMPORTANT]
> If the programming language that you want to scan is not yet supported by our plugin, or if you want to add support for a cryptography library from scratch, please read [*Extending the Sonar Cryptography Plugin to add support for another language or cryptography library*](./LANGUAGE_SUPPORT.md) in parallel.

## Writing a detection rule

For a relatively easy and short syntax, we follow the [builder design pattern](https://refactoring.guru/design-patterns/builder) to let you construct detection rules step by step.
The interface specifying precisely this builder pattern (the allowed ordering of the construction steps) is [`IDetectionRule`](../engine/src/main/java/com/ibm/engine/rule/IDetectionRule.java).

The entry-point of a detection rule is a function call (or similarly a class instantiation).
A cryptography library will indeed provide you with various functions you can call to perform a cryptographic operation.
The information about the involved cryptography assets can be part of the function name (a function called `aesEncrypt()`), of the function arguments (a function `encrypt(String algorithmName)`) or of the object on which the function is called (an `encrypt()` function called on a `crypto.AES` object).
Sometimes, it is a mix of everything.
But in each case, there is an expression for the relevant language that we want to detect in order to extract the necessary cryptographic information.

### Specification

Because visualizing the builder pattern from the [`IDetectionRule`](../engine/src/main/java/com/ibm/engine/rule/IDetectionRule.java) interface is not trivial, we provide below a *regex-like* specification indicating how you can order the construction steps to detect a function call.
It contains these three *regex-like* syntax elements:
- `[ ... ]?`: an optional builder statement
- `[ ... ]+`: one or more repetitions of the enclosed statement
- `A | B` indicates that exactly one of A or B must be chosen

```java
new DetectionRuleBuilder<T>()
     .createDetectionRule()
     .forObjectTypes(types) | .forObjectExactTypes(types)
     .forMethods(names) | .forConstructor()
     [.shouldBeDetectedAs(actionFactory)]?
     [
         .withMethodParameter(type) | .withMethodParameterMatchExactType(type)
         [
             .shouldBeDetectedAs(valueFactory)
             [.asChildOfParameterWithId(id)]?
         ]?
         [.addDependingDetectionRules(detectionRules)]?
     ]+
     .buildForContext(detectionValueContext)
     .withDependingDetectionRules(detectionRules) | .withoutDependingDetectionRules()
```

You may have noticed that this specification does not allow constructing rules for function calls with no parameters.
Indeed, to keep the specification above simpler, we handle this case separately [later](#special-cases-no-parameters-and-any-parameters).

### Detailed explanations

Writing a detection rule starts with instantiating a new [`DetectionRuleBuilder`](../engine/src/main/java/com/ibm/engine/rule/builder/DetectionRuleBuilder.java) and calling its `createDetectionRule()` method.
Notice that `DetectionRuleBuilder<T>` is a generic class, that should be parametrized with a language-specific type (learn more [here](./LANGUAGE_SUPPORT.md#identifying-the-four-classes-to-use-in-generics)).
Then, the two next builder steps aim at identifying the function call that you want to capture, by specifying first its type and then its name.

To specify its type(s), you can use `forObjectTypes(String... types)` to capture any function call that is called on an object whose type is matching one of the provided types **or subtypes**. Instead, you can also use `.forObjectExactTypes(String... types)` to only capture function calls matching one of the provided exact types (and not their subtypes).

> [!NOTE]
> In some languages, such as Python, functions can be defined directly in a file and not in a class. In this case, the function is not "called on an object", so the meaning of the specified types depends on the implementation of the language support in the engine module: you should look into the documentation or code describing what this "object type" represents in your language. In particular, you can look into the implementation of the function `getInvokedObjectTypeString` in the [`ILanguageTranslation`](../engine/src/main/java/com/ibm/engine/language/ILanguageTranslation.java) implementation of your language. For example in Python, we define this type as the "fully qualified name" of the function, which is its full import path.

You then have to specify the name(s) of the function(s) you want to capture using `forMethods(String... names)`.
Alternatively, you can use `forConstructor()` to capture constructors of the object specified previously (note that constructors are internally defined as `<init>` functions, since this is the representation used by the sonar language parsers).

Then, you can add an optional `shouldBeDetectedAs(IActionFactory<T> actionFactory)` step.
This allows you to capture some information related to your function (and not its parameters).
The information that you capture must be a [`IActionFactory`](../engine/src/main/java/com/ibm/engine/model/factory/IActionFactory.java), so typically an action like "encrypt" or "hash". Several classes already implement `IActionFactory` and offer to choose among common actions.
Alternatively, [`ValueActionFactory`](../engine/src/main/java/com/ibm/engine/model/factory/ValueActionFactory.java) allows you to capture any string value that you provide.
For example, for a function call `initAes()` or `AES.init()`, here is the place to capture the use of the AES algorithm, using `shouldBeDetectedAs(new ValueActionFactory<>("AES")`.

> [!IMPORTANT]
> When defining detection rules, `shouldBeDetectedAs` is the only statement which specify the "capture" of information. It can be done at the top level of a detection rule (like we just explained), or at the level of a function parameter (explained later below). 

At this point, to identify the exact function call that we want to detect, we have to specify all the parameters of the function call.
We therefore add `withMethodParameter(String type)` for each parameter, with its type.
Similarly to previously, we can use `withMethodParameterMatchExactType(String type)` instead, if we want to capture function calls where the parameter matches with the exact type (and not a subtype).

Then, below each specified method parameter, we can optionally capture the value of this parameter using `shouldBeDetectedAs(IValueFactory<T> valueFactory)`.
This is similar to the `shouldBeDetectedAs(IActionFactory<T> actionFactory)` step, but we now capture parameter information in the form of a [`IValueFactory`](../engine/src/main/java/com/ibm/engine/model/factory/IValueFactory.java).
We offer multiple classes implementing `IValueFactory` allowing you to capture various information. Here are two common examples:
- The parameter contains a string specifying the chosen algorithm (like in the function call `encrypt("AES")`): `shouldBeDetectedAs(new AlgorithmFactory<>())` will capture the string `AES`.
- The parameter contains an integer specifying the bit size of the key (like in the function call `createNewKeyWithSize(256)`): `shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))` will capture the integer `256`.

This step may optionally be followed by a `asChildOfParameterWithId(int id)` statement, which provides finer-grained control for structuring the tree-shape of detected values.
Indeed, by default, all values detected with `shouldBeDetectedAs` in a same rule are set at the same level in the tree of detections (no matter if it's a top level or a parameter detection).
The step `asChildOfParameterWithId` allows you to put the associated detected value below (in the tree) another detection identified by `id`.
The `id` of a detected value is `-1` if it comes from the top level detection, or the index (starting at `0`) of the parameter detection of the rule.
We recommend looking at the [detailed example](#example) to better understand how this works.

After this optional capture phase, there is another optional step to add dependent detection rules to the parameter, using `addDependingDetectionRules(List<IDetectionRule<T>> detectionRules)`.
This step will apply the provided detection rules on the associated function parameter, which may result in additional captured values.
This can be very useful when your function parameter is a value deriving from another function call which uses another parameter that you want to capture.
In the tree of detected values, the values detected by these dependent detection rules are placed under the detections of the parent detection rules.

At this point, you should have repeated all the steps starting from the `withMethodParameter` to here as many times as there are parameters in the function that you want to capture.

### Go struct literals and arguments

Use `forConstructor()` to match a Go struct literal. Name each field with
`withMethodParameter("MinVersion")` and interpret its value with a factory such as
`shouldBeDetectedAs(new ProtocolFactory<>())`. A rule that declares fields matches when at
least one of those fields is present.

Choose the entry rule according to what the finding reports.
[GoCryptoTLS](../go/src/main/java/com/ibm/plugin/rules/detection/gocrypto/GoCryptoTLS.java)
registers only `tls.Config` in `buildRules()`. This covers package initializers, return values,
inline arguments and nested fields such as `http.Server.TLSConfig`.

To follow a struct or factory result into a function, attach the function to the producer with
`withDependingDetectionRules` and mark the argument that receives it with `asReceiver()`.
For example, `tls.Dial` receives the config third, while `tls.Client` receives it second.
The adapter checks that argument against the producer, including inline literals, `&cfg` and
pointer aliases in the same block. Each matched operation belongs to the constructor's
finding. See [GoStructFieldsTest](../go/src/test/java/com/ibm/engine/language/go/GoStructFieldsTest.java)
for a function that takes two arguments of the same type.

For a local struct, the constructor rule includes definite field writes in the same block
until the struct is replaced or the block ends. It reports the literal once, even when
several calls use the struct.

When a call reports an asset of its own and the struct supplies details, register the call
and attach the constructor to its parameter with `addDependingDetectionRules`. The argument
trace reads the fields at that call. Register the constructor separately only if it represents
an independent finding.

A write through a pointer alias updates the original, while a struct copy keeps the values
it had when copied. An empty literal can match once a declared field is set. A conditional
write, an ambiguous alias write or an unresolved overwrite leaves the affected field unknown
until a definite write replaces it.
See [GoStructFieldsTest](../go/src/test/java/com/ibm/engine/language/go/GoStructFieldsTest.java).

### Named method parameters

For Python and C# rules, `withNamedMethodParameter(String name, String type)` declares a required
parameter, and `withOptionalNamedMethodParameter(String name, String type)` declares one that
may be omitted. Both methods are part of the shared rule builder, but **only Python and C# currently
support matching them**. Using either declaration with an unsupported language fails when
the detection store is created; it does not silently fall back to positional-only matching.

Declare any `withMethodParameter` calls first, then required named parameters, then optional
named parameters. A `withMethodParameter` declaration in a mixed rule requires an actual
positional argument, not a keyword argument at the same index. To support both `a=` and
positional `a`, declare `a` with `withNamedMethodParameter("a", "str")` instead. For example,
to detect `Foo.f(a, b, c=None)` when callers may reorder `a`, `b`, and `c`:

```java
new DetectionRuleBuilder<Tree>()
    .createDetectionRule()
    .forObjectTypes("test.module.Foo")
    .forMethods("f")
    .shouldBeDetectedAs(new ValueActionFactory<>("f"))
    .withNamedMethodParameter("a", "str")
    .withNamedMethodParameter("b", "int")
    .withOptionalNamedMethodParameter("c", "str")
    .buildForContext(new DigestContext())
    .withoutDependingDetectionRules();
```

The Python binder resolves each named parameter by its keyword argument first, or by the
positional argument at its declared index if that argument has no keyword marker. A missing
or wrong-type required parameter prevents the *entire* rule from firing; an absent or
wrong-type optional parameter is skipped while the rest of the rule can still fire. Unpacking
(`*args` or `**kwargs`) cannot be resolved statically and is rejected for named-parameter
rules. Extra unknown keyword arguments are ignored. Positional-only rules continue using
their existing matcher.

An exact Python rule can follow an object directly or select it from a fixed-length tuple
or list. For example, these parameters use the same producer rules:

```java
.withOptionalNamedMethodParameter("context", ANY)
.addDependingDetectionRules(producers)
.withOptionalNamedMethodParameter("pair", ANY)
.addDependingDetectionRules(producers, PythonArgumentTrace.sequenceElement(0, 2))
```

`sequenceElement(index, length)` uses a zero-based index. A different length, unpacking,
list mutation or an ambiguous assignment supplies no object. Adapters without selector
support reject the rule when creating the detection store. For instance methods, use the full name of
the constructor or factory in `forObjectExactTypes`, e.g. `transport.Client` for
`client = Client(); client.connect(...)`.

Use the normal named parameter binder for constructor arguments. Attach attribute rules
to the producer with `withDependingDetectionRules`, just like rules for receiver methods:

```java
new DetectionRuleBuilder<Tree>()
    .createDetectionRule()
    .forObjectExactTypes("ssl.SSLContext")
    .forConstructor()
    .shouldBeDetectedAs(new ValueActionFactory<>("context"))
    .withNamedMethodParameter("protocol", ANY)
    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
    .buildForContext(new ProtocolContext())
    .withDependingDetectionRules(List.of(
        PythonArgumentTrace.attribute("minimum_version", new ParameterIdentifierFactory<>(),
            new ProtocolContext(Map.of("bound", "min"))),
        PythonArgumentTrace.attribute("maximum_version", new ParameterIdentifierFactory<>(),
            new ProtocolContext(Map.of("bound", "max")))));
```

For straight-line Python locals, each read uses the assignment in effect at that point.
For example, after `saved = ctx` and `pair = (ctx, host)`, rebinding `ctx` changes neither
`saved` nor the object in `pair`. Constructor arguments are read at construction, while
attribute rules see writes to the selected object up to the consuming call. An unknown
or ambiguous reassignment never restores an earlier binding. Imported constants retain
their qualified names. Conditional, conflicting or ambiguous attribute writes leave that
attribute unresolved. See [PythonObjectArgumentTest](../python/src/test/java/com/ibm/engine/language/python/PythonObjectArgumentTest.java).

The C# binder (`CSharpNamedArgumentBinder`) uses C# named arguments (`Foo.F(a: x, b: y)`) and
performs the overload resolution the C# frontend has no semantic model for. It fills each declared
parameter in three steps, first match wins: by keyword, wherever the argument sits in the call; by
position, but only when that argument carries no keyword of its own and its inferred type is not
definitely incompatible with the declared type; and failing both, by declared type, when exactly
one unclaimed argument can supply it. An argument already taken by one parameter is never offered
to another, so one value can never fill two slots.

The third step is what separates two .NET overloads that share an arity but order their parameters
differently, which happens throughout `System.Security.Cryptography`: `RSA.SignData` moves the hash
and padding from indices one and two to three and four depending on the overload. It relies on
`CSharpTypeInference`, a syntactic type inference with three levels of strictness. The permissive
one feeds the `MethodMatcher`, where a wrong rejection loses the whole detection; the other two
feed this binder, where a wrong rejection only leaves one parameter uncaptured while a wrong
acceptance would attach a value to the wrong parameter.

A call is accepted only when its argument count lies in the band `[required, declared]`, where
`required` counts the positional and non-optional named parameters. Because .NET overloads are
distinguished by arity, that band is what keeps one rule per overload from also matching a sibling
overload. A required parameter that cannot be filled rejects the call outright, since that means
the call is a different overload than the rule describes.

### Java receivers stored in a map

Java follows `withDependingDetectionRules` through a local map when the producer is the
value passed to `put` and the call is made directly on the result of `get`. For example,
the `initialize` rule supplies the size to the `getInstance` finding here:

```java
Map<String, KeyPairGenerator> generators = new HashMap<>();
generators.put("rsa", KeyPairGenerator.getInstance("RSA"));
generators.get("rsa").initialize(3072);
```

The map must be created in the same block with `new HashMap`, `new LinkedHashMap` or
`new ConcurrentHashMap`. The keys must resolve to the same constant. A later `put` on
another known key leaves the entry intact. A possible overwrite, removal, reassignment or
escape through another variable or method stops the trace. The original finding remains.
See [MapReceiverTest](../java/src/test/java/com/ibm/plugin/rules/issues/MapReceiverTest.java).

### Java argument selectors and local variables

On an exact Java rule, `addDependingDetectionRules(rules, selector)` passes the argument
as written to the selector. Java then traces the selected expression just as it would a
direct argument. For example, selecting `current` from `new Pair(other, current)` lets the
rules follow `current` to its constructor or find calls on `current`. Returning
`Optional.empty()` skips the dependency. With `addDependingDetectionRules(rules)`, Java
traces the whole argument.
See [JavaArgumentSelectionTest](../java/src/test/java/com/ibm/engine/language/java/JavaArgumentSelectionTest.java).

When all the dependent rules match constructors, Java traces a local variable back to the
assignment that reaches the read. A local alias keeps the value it had when copied. For
example, `factory.generatePrivate(spec)` gets its key size from the constructor assigned
to `spec`. If different assignments can reach the call, the scanner reports the private key
and its algorithm without a size. An unconditional assignment after the branches and before
the call resolves that ambiguity.
See [KeySpecAssignmentTest](../java/src/test/java/com/ibm/plugin/rules/issues/KeySpecAssignmentTest.java).

### Java builder arguments

A Java argument is often the result of a builder, as in
`new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(id).build(), body)`. A plain
`addDependingDetectionRules` follows the outer `build()` call, but the algorithm is set on the
constructor at the start of the chain. Select that constructor with
`JavaArgumentTrace.builder(type, terminal, steps...)` and match it with an ordinary
`forConstructor()` rule:

```java
.withMethodParameter("com.nimbusds.jose.JWSHeader")
.addDependingDetectionRules(
        List.of(header),
        JavaArgumentTrace.builder(
                "com.nimbusds.jose.JWSHeader$Builder", "build", "keyID", "type"))
```

The selector walks from the `terminal` call back through the declared `steps` to the call that
created the builder, inline or through local variables. An argument that is not built, such as
`new JWSHeader(JWSAlgorithm.ES256)`, is selected unchanged and reaches the same rules. Declare only
steps that cannot change the value you capture: in Nimbus, `JWEHeader.Builder.alg(...)` replaces
the constructor's algorithm, so it must not be a step of a rule that reads that algorithm.

A local variable is followed to its initializer only if it is never assigned again, and each use
of a followed builder must call declared steps, optionally ending with the terminal. A parameter,
a field, an undeclared step or a builder passed to another method supplies nothing. A parsed or
copied object is selected as the call that returned it, so a constructor rule does not match it.
See [ResolveBuilderArgumentTest](../java/src/test/java/com/ibm/plugin/rules/resolve/ResolveBuilderArgumentTest.java).

A statically imported constant resolves as its qualified form does, so `ES256` after
`import static com.nimbusds.jose.JWSAlgorithm.ES256` yields `ES256`. A static field declared in the
analyzed source resolves to its initializer, so `Other.ES256` initialized to
`JWSAlgorithm.RS256` yields `RS256`, not its own name.

### Argument selectors in Go and C#

Go and C# rules accept a selector too, written as a `Function<T, Optional<T>>` over the language's
own tree. It receives the bound argument: in C#, the argument the named binder placed for the
parameter. Whatever it returns is followed the way an unselected argument would be, so Go still
traces a selected local variable to its producer. An empty result skips the dependency, leaving no
child for that parameter. Neither language has a builder selector yet, because no Go or .NET rule
passes a built object. C/C++ rules still reject selectors when the detection store is created.

### C/C++ receiver arguments

A rule attached with `withDependingDetectionRules` matches the calls on its parent's object,
`object.method(...)`. A C API has no such call: it gives the object to a function as an argument.
By default, a C/C++ follow-up rule therefore takes the first argument as the receiver, as `ctx` in
`EVP_DigestInit_ex(ctx, ...)`. If the function takes the object at another position, declare that
parameter with `asReceiver()`:

```java
// EVP_EncryptInit_ex(ctx, cipher, impl, key, iv), followed from EVP_aes_256_gcm()
.forMethods("EVP_EncryptInit_ex")
.shouldBeDetectedAs(new CipherActionFactory<>(CipherAction.Action.ENCRYPT))
.withMethodParameter(MethodMatcher.ANY)
.withMethodParameter(MethodMatcher.ANY)
.asReceiver()
.withMethodParameter(MethodMatcher.ANY)
...
```

The same holds for a handle the parent passes on with `addDependingDetectionRules`, such as the
context of `SHA256_Init(&c)` that `SHA256_Final(md, &c)` receives second.

The receiver argument can be the variable that holds the object, its address (`&c`), or an
unstored result such as `EVP_aes_256_gcm()`. The call matches only if the object is that argument;
it does not match if the object is the first argument or if a member function is called on it. This
keeps `EVP_CIPHER_CTX_copy(out, in)` apart from a call on `out`. `asReceiver()` comes directly
after the parameter's declaration, so that parameter neither captures a value nor has depending
rules. A rule has at most one receiver parameter. C/C++ and Go support this declaration;
other languages reject the rule when the detection store is created. See
[CxxReceiverParameterTest](../cpp/src/test/java/com/ibm/plugin/rules/detection/CxxReceiverParameterTest.java).

Then, `buildForContext(DetectionContext detectionValueContext)` defines the detection context ([`DetectionContext`](../engine/src/main/java/com/ibm/engine/model/context/DetectionContext.java)) for all the detected values of your rule (but detections from dependent rules have their own context).
A detection context is therefore linked to each detected value, and is designed to categorize your findings and to help you carry additional information that is not present in the detected value.
For example, suppose you have two function calls `Cipher.getInstance("AES")` and `SecretKeyFactory.getInstance("AES")`. When writing detection rules to capture their cryptography information, you will in both cases capture the algorithm value "AES".
But using the detection context, you can distinguish these two values. In the first case, using `buildForContext(new CipherContext())`, you can capture "AES" knowing that it is a cipher.
In the second case, using `buildForContext(new SecretKeyContext())`, you can capture "AES" knowing that it is a secret key.
Additionally, you can add more precise information in your context if necessary, using the constructor `DetectionContext(@Nonnull Map<String, String> properties)` to add (multiple) properties to any context.
For example, to specify that your AES cipher is a block cipher, you can use the specific context `buildForContext(new CipherContext(Map.of("kind", "BLOCK_CIPHER"))`. This context first coarsely categorizes your finding as related to ciphers, and specifies more precisely that it is a block cipher.

A rule does not name its library itself: the [`DetectionRuleSet`](../engine/src/main/java/com/ibm/engine/rule/DetectionRuleSet.java) that declares it does, with [`@LibraryVersions`](../engine/src/main/java/com/ibm/engine/rule/version/LibraryVersions.java) (see [below](#rules-for-apis-that-only-some-library-releases-have)). That one annotation is what the engine selects rules by, what translators and enrichers use to tell libraries apart (`DetectionLocation.libraryIfAny()`), and what the CBOM records.

And finally, we can finish the specification of the detection rules by adding top level dependent detection rules with `withDependingDetectionRules(List<IDetectionRule<T>> detectionRules)` (or not, using `withoutDependingDetectionRules()` instead).
These are similar to the parameter dependent rules, but instead of applying these rules on a parameter, they are applied to the object itself, i.e. to the object with which the rule matched in the first place[^2].

[^2]: Currently, findings of top level dependent detection rules are added below *each* (top level and parameter) detections of the rules in the tree of detected values, *except* for parameter detections using `asChildOfParameterWithId`. More information [here](https://github.com/cbomkit/sonar-cryptography/pull/142).

> [!TIP]
> You will find all the classes implementing the action factories, value factories and contexts (that you may use in the functions described above) in the [`model`](../engine/src/main/java/com/ibm/engine/model/) directory of the engine.

### Example

To showcase what we just explained, here is an example of Java source code.
Let's say that we want to capture all the cryptography information related to the `CFBBlockCipher`: the CFB mode, the AES base cipher, the block size of 256, and additional information linked to the `cfb.init(...)` function call.

```java
public void AESCipherCFBmode(byte[] key) {
    BlockCipher aes = AESEngine.newInstance();
    CFBBlockCipher cfb = new CFBBlockCipher(aes, 256);
    KeyParameter kp = new KeyParameter(key);
    cfb.init(false, kp);
    return;
}
```

We therefore write the rule below (this is the actual rule defined in [`BcBlockCipher`](../java/src/main/java/com/ibm/plugin/rules/detection/bc/blockcipher/BcBlockCipher.java)):
```java
new DetectionRuleBuilder<Tree>()
    .createDetectionRule()
    .forObjectTypes("org.bouncycastle.crypto.modes.CFBBlockCipher")
    .forConstructor()
    .shouldBeDetectedAs(new ValueActionFactory<>("CFBBlockCipher"))
    .withMethodParameter("org.bouncycastle.crypto.BlockCipher")
        .addDependingDetectionRules(RuleSets.rulesOf(BcBlockCipherEngine.class))
    .withMethodParameter("int")
        .shouldBeDetectedAs(new BlockSizeFactory<>(Size.UnitType.BIT))
        .asChildOfParameterWithId(-1)
    .buildForContext(context)
    .withDependingDetectionRules(RuleSets.rulesOf(BcBlockCipherInit.class));
```

Here `context` is `new CipherContext(Map.of("kind", "BLOCK_CIPHER"))` by default, but `BcBlockCipher` extends [`ContextualDetectionRuleSet<Tree, DetectionContext>`](../engine/src/main/java/com/ibm/engine/rule/ContextualDetectionRuleSet.java), so a caller can override it with `RuleSet.of(BcBlockCipher.class).withOverrides(someContext)`. See the section on `ContextualDetectionRuleSet` and `RuleSets` in [*Extending the Sonar Cryptography Plugin for another language*](./LANGUAGE_SUPPORT.md#registering-your-rule) for how this works.

We first specify the exact function call that we want to capture, which is here the constructor of the `org.bouncycastle.crypto.modes.CFBBlockCipher` object, with two parameters (of type `org.bouncycastle.crypto.BlockCipher` and `int`).

The value "CFBBlockCipher" (from which the translation later extracts the CFB mode) is captured using a top level detection `shouldBeDetectedAs(new ValueActionFactory<>("CFBBlockCipher"))`. To categorize this finding, we use the detection context `new CipherContext(Map.of("kind", "BLOCK_CIPHER"))`.
We also capture directly the second parameter of the function rule; the block size "256" (it will be attributed the same context, but we can distinguish it from the top level detection as it will be captured as a `BlockSize` object).
This parameter detection is placed below the top level detection using `asChildOfParameterWithId(-1)`.

To capture the first parameter, we rely instead on a list of dependent detection rules `RuleSets.rulesOf(BcBlockCipherEngine.class)`, that should capture all the possible `BlockCipher` classes existing in the library. In our case, a dependent rule targeting `AESEngine.newInstance()` should capture the value "AES", with a context that should specify that it is the base cipher.

Finally, a list of top level dependent detection rules `RuleSets.rulesOf(BcBlockCipherInit.class)` should capture some information contained in the `cfb.init(...)` function call.
This top level dependent detection should be placed only below the `BlockCipher` detection (and not below the `int` detection because it uses `asChildOfParameterWithId`).


### Special cases: no parameter and any parameters

Recall that we have not discussed the case where we want to detect a function call without parameters.
We provide below another *regex-like* specification indicating how you can order the construction steps for two special cases.

```java
new DetectionRuleBuilder<T>()
    .createDetectionRule()
    .forObjectTypes(types) | .forObjectExactTypes(types)
    .forMethods(names) | .forConstructor()
    .shouldBeDetectedAs(actionFactory)
    .withoutParameters() | withAnyParameters()
    .buildForContext(detectionValueContext)
    .withDependingDetectionRules(detectionRules) | .withoutDependingDetectionRules()
```

Where you would previously use `withMethodParameter`, you can instead use `withoutParameters()` to indicate that you want to capture a method that does not have parameters.
You can also use `withAnyParameters()` at the same place, this time to indicate that you want to capture any function that satisfy the object type and method name conditions, no matter its parameters.

With these two special steps, you cannot capture any information related to the parameters.
This is why these steps are available **only** when you specify a top level detection (using `shouldBeDetectedAs(IActionFactory<T> actionFactory)`).

### Rules for APIs that only some library releases have

Libraries add, move and remove classes between releases. Bouncy Castle 1.84, for example, copied `MLDSASigner` from `org.bouncycastle.pqc.crypto.mldsa` to `org.bouncycastle.crypto.signers`, and 1.86 removed the original. Keep the rules for older releases, because the scanned code may still use one; mark instead which releases each rule set targets, with [`@LibraryVersions`](../engine/src/main/java/com/ibm/engine/rule/version/LibraryVersions.java):

```java
public final class BcMLDSASigner extends DetectionRuleSet<Tree> {

    @LibraryVersions(library = "bcprov", since = "1.79", until = "1.86", note = "removed from pqc.crypto.mldsa")
    static final class From179Until186 extends DetectionRuleSet<Tree> { /* rules for pqc.crypto.mldsa.MLDSASigner */ }

    @LibraryVersions(library = "bcprov", since = "1.84", note = "copied to crypto.signers")
    static final class Since184 extends DetectionRuleSet<Tree> { /* rules for crypto.signers.MLDSASigner */ }

    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(From179Until186.class, Since184.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
```

- The range is half-open, `[since, until)`: `since` is the first release with the API, `until` the first one without it. Leave a bound out for an open range. Versions are dot-separated numbers.
- Set `until` only once a release has removed or moved the API, to that release. While the newest release still has the API, leave `until` out. Each bound then records a past change, so a new library release never requires raising one; it only requires adding an `until` where it removes something.
- Tag every rule set that declares rules, with no bounds where the API never changed (`@LibraryVersions(library = "bcprov", note = "every release")`), so an analysis that does not list the library skips all its rules. The annotation is the only place a rule's library is declared: the engine selects by it, and translators and enrichers that differ by library read it from the location (`DetectionLocation.libraryIfAny()`). Use the library's package-manager name as its id (`spring-security`, `nimbus-jose-jwt`), one id per separately versioned library.
- Mark an API the runtime provides as a platform: `@LibraryVersions(library = "jdk", platform = true, note = "every release")`. The platform ids are `jdk`, `servlet` and `jax-rs` in Java, `go` in Go, and `dotnet`, `dotnet-framework` (APIs only .NET Framework has) and `windows` in C#. A platform's rule sets run under any selection that does not name the platform, so a scan for `bcprov@1.81` still runs the JCA rules. Naming it, e.g. `go@1.22`, also selects by the set's range, so give a platform's set a `since` where its API was added in a release the platform's range test checks. [`GoPlatformRangeTest`](../go/src/test/java/com/ibm/plugin/rules/detection/version/GoPlatformRangeTest.java) checks the `go` ranges from Go 1.21 on against Go's `api/go1.N.txt` files, and [`DotNetPlatformRangeTest`](../csharp/src/test/java/com/ibm/plugin/rules/detection/version/DotNetPlatformRangeTest.java) the `dotnet` ranges from .NET 6 on against the reference packs, and which types only .NET Framework has. A .NET type that also ships as a NuGet package for earlier targets (`OUT_OF_BAND` there) stays unbounded. Both pin their data by SHA-256 (`go-api.properties`, `dotnet-ref.properties`) and fetch it into the local Maven repository, as the Java test jars are. To check a new release, pin its file or package and add it to the fetch in the module's `pom.xml`. Only registries that just combine other sets may leave the annotation out; a rule set with rules of its own and no annotation does not run once any library is listed.
- Each rule set carries one range. When a role mixes ranges, give each range a nested class, named after its bounds (`AllReleases`, `Until184`, `Since181`, `From179Until186`), and let the enclosing set list them all. A class that moved appears once per package, each in the nested class of the range it lived there.
- Build nested sets through `RuleSets.rulesOf` (or `RuleSet.of(...).withOverrides(...)` for a `ContextualDetectionRuleSet`), so each rule stays attributed to the set that declares it: `RuleSets.declaringRuleSet(rule)` then returns that set, and `RuleSets.versionsOf(set)` its range.

For Bouncy Castle, [`BouncyCastleVersionRangeTest`](../java/src/test/java/com/ibm/plugin/rules/detection/bc/BouncyCastleVersionRangeTest.java) checks every range against the classes each release in `BouncyCastleJars.RELEASES` ships. A rule applies to the releases that ship every Bouncy Castle type it names; a set's range must cover exactly those releases, a set without bounds may only name classes every release ships, and every set must name `bcprov`. Each bound must be one of the releases the test checks, so a guessed `until` beyond the newest one fails. To add a release, pin its jar's SHA-256 in [`java/src/test/resources/test-jars.properties`](../java/src/test/resources/test-jars.properties), add a matching `<test-jar>` call to the `fetch-test-jars` execution in [`java/pom.xml`](../java/pom.xml), and append the version to `BouncyCastleJars.RELEASES`; the test then lists every rule set the release affects.

The ranges take effect in two ways:

- **Selection.** When an analysis is given the releases a project uses (`sonar.cryptoScanner.libraries=bcprov@1.81` in the plugin, `ScannerService.setLibraries(...)` in the standalone library), a library's rule set runs only if that library is given and its range includes the given release. A platform's rule set runs unless its platform is given with a release outside its range. With nothing given, every rule runs. The engine applies this wherever it starts or follows a rule: a top-level rule in `DetectionExecutive`, and the rules a finding leads to, through its calls, parameters and hooks, in `Handler.selected(...)`. The selection is held for the running analysis in [`LibrarySelections`](../engine/src/main/java/com/ibm/engine/rule/version/LibrarySelections.java), per language support class where the standalone library scans languages concurrently. The library ids a user can select are the ones the rule sets declare in `@LibraryVersions`, collected while rule sets are built (`RuleSets.declaredLibraries()`), so a new library needs no registration beyond its annotations. A language module therefore exposes `buildDetectionRules()`, which the plugin calls for every available language before it reads the setting.
- **The CBOM.** Each finding of a library's rule set records the library and range on its location (`DetectionLocation.libraryRange()`), and the CBOM writes it as a `cbomkit:library` component property in Maven range notation, e.g. `bcprov@[1.84,)` or `bcprov@(,1.87)` (`bcprov@*` for a set tagged without a range). Platform findings record no range. A component that a platform rule found too also lists `*`, so the ranges never suggest the asset depends on those releases alone. Translators build locations through `ITranslator.locationOf(...)`, which attaches the range, so a language needs no code of its own for this either.

Detecting the release from the project's build is not supported yet ([#650](https://github.com/cbomkit/sonar-cryptography/issues/650)).

## Translating findings of a detection rule

Once you have written your detection rule, and once this rule detects findings when scanning some source code, you will obtain a tree of captured values.
The aim of the translation is to represent these values in a standardized, language-independent tree in the cryptographic domain.
For this, you should represent your cryptographic assets and values using the standard classes defined in the [`model`](../mapper/src/main/java/com/ibm/mapper/model/) directory of the *mapper* module (and not of the engine module like before).

### If your detected asset is generic

Let's start with the simplest case: suppose you are detecting a generic value, independent of any algorithm, like a key size.
Suppose you detect the value `"256"` as a `KeySize`.
In this case, you don't have to use algorithm-specific classes of our model, you can simply translate it to the appropriate equivalent class of the model, which is in this case `KeyLength`.
This simple translation would look like:
```java
if (value instanceof KeySize<Tree> keySize) {
    KeyLength keyLength = new KeyLength(keySize.getValue(), detectionLocation);
    return Optional.of(keyLength);
}
```

### If your detected asset is already specified in our model

Let's suppose you detect the string `"AESEngine"` corresponding to the instantiation of a new AES block cipher.
Because our model already contains the [`AES`](../mapper/src/main/java/com/ibm/mapper/model/algorithms/AES.java) algorithm, you can simply use it.
This concretely means that in the mapper file (implementing [`IMapper`](../mapper/src/main/java/com/ibm/mapper/mapper/IMapper.java)) in which you are implementing this translation, you should return a `new Optional.of(new AES(detectionLocation))` when `parse("AESEngine", detectionLocation)` is called.

Every time you are using one of these predefined model algorithm, you should have a look at its class: it may contain various constructors for various use cases.
For example, if your `"AESEngine"` call was instead used for authenticated encryption (and you would carry this information through the detection context for example), you should instead translate it using the constructor `new AES(AuthenticatedEncryption.class, detectionLocation)`.

### If your detected asset is not yet specified in our model: add it!

Suppose you are detecting the string `"KalynaEngine"`, corresponding to the Kalyna block cipher which is not yet part of our model.
We explain how you can add Kalyna to our general model, which you can then use for your translation.

First, find resources about Kalyna, like its [Wikipedia page](https://en.wikipedia.org/wiki/Kalyna_(cipher)) or an official [paper](https://eprint.iacr.org/2015/650.pdf).
Kalyna is also sometimes referred as "DSTU 7624:2014", which we will add to the class documentation.

Using this knowledge, we first need to find the _base class_ of Kalyna: is it an [`Algorithm`](../mapper/src/main/java/com/ibm/mapper/model/Algorithm.java), [`Mode`](../mapper/src/main/java/com/ibm/mapper/model/Mode.java), [`Padding`](../mapper/src/main/java/com/ibm/mapper/model/Padding.java), [`EllipticCurve`](../mapper/src/main/java/com/ibm/mapper/model/EllipticCurve.java) or [`Protocol`](../mapper/src/main/java/com/ibm/mapper/model/Protocol.java)? It is an `Algorithm`.

Then, we look into the _primitives_ which can apply to Kalyna: these are the classes at the root of [`model`](../mapper/src/main/java/com/ibm/mapper/model/) implementing [`IPrimitive`](../mapper/src/main/java/com/ibm/mapper/model/IPrimitive.java).
Kalyna is mainly used as a [`BlockCipher`](../mapper/src/main/java/com/ibm/mapper/model/BlockCipher.java), but can also be used as a [`Mac`](../mapper/src/main/java/com/ibm/mapper/model/Mac.java) or a [`KeyWrap`](../mapper/src/main/java/com/ibm/mapper/model/KeyWrap.java).

Therefore, we start writing the class [`Kalyna`](../mapper/src/main/java/com/ibm/mapper/model/algorithms/Kalyna.java), with its basic documentation, as:
```java
/**
 *
 *
 * <h2>{@value #NAME}</h2>
 *
 * <p>
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://en.wikipedia.org/wiki/Kalyna_(cipher)
 *   <li>https://eprint.iacr.org/2015/650.pdf
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>DSTU 7624:2014
 * </ul>
 */
public final class Kalyna extends Algorithm implements BlockCipher, Mac, KeyWrap {

    private static final String NAME = "Kalyna";
```

You then should define multiple constructors which could be useful in the context of Kalyna.
Because it is primarily a `BlockCipher`, let's add a basic constructor, and a second one adding the size of the block:
```java
public Kalyna(@Nonnull DetectionLocation detectionLocation) {
    super(NAME, BlockCipher.class, detectionLocation);
}

public Kalyna(int blockSize, @Nonnull DetectionLocation detectionLocation) {
    this(detectionLocation);
    this.put(new BlockSize(blockSize, detectionLocation));
}
```

Here, we have added the `BlockSize` as a parameter, but there are a lot of other building blocks in this cryptography model. You can explore all the possibilities at the root of [`model`](../mapper/src/main/java/com/ibm/mapper/model/) and in its [`functionality`](../mapper/src/main/java/com/ibm/mapper/model/functionality/) subdirectory.

However, it is important to note that Kalyna is not _always_ a `BlockCipher` (as it also implements `Mac` and `KeyWrap`), and an easy way to let the user instantiate a Kalyna with the kind of its choice is to have this kind of constructor:
```java
public Kalyna(@Nonnull final Class<? extends IPrimitive> asKind, @Nonnull Kalyna kalyna) {
    super(kalyna, asKind);
}
```

### The output of the translation

The translation of the tree of detected findings is done node-by-node.
A tree of translated values is built while you are translating your detected values.
During the translation phase, the tree keeps its overall shape
This means that the translation of a child node of a detected value will be appended to the translation of this detected value.

```mermaid
flowchart LR
    subgraph DETECTED["Tree of detected values"]
        direction TB
        D1["<b>CCMBlockCipher</b><br/>ValueAction<br/>CipherContext&lt;kind: AEAD_BLOCK_CIPHER&gt;"]
        D2["<b>AESEngine</b><br/>ValueAction<br/>CipherContext&lt;kind: ENGINE_FOR_AEAD&gt;"]
        D3["<b>1</b><br/>OperationMode<br/>CipherContext&lt;kind: ENCRYPTION_STATUS&gt;"]
        D4["<b>128</b><br/>MacSize&lt;bit&gt;<br/>AlgorithmParameterContext&lt;kind: AEAD&gt;"]
        D1 --- D2
        D1 --- D3
        D3 --- D4
    end

    subgraph TRANSLATED["Tree of translated values"]
        direction TB
        T1["<i>UNKNOWN</i><br/>AuthenticatedEncryption (Algorithm)"]
        T1M["<b>CCM</b><br/>Mode"]
        T2["<b>AES</b><br/>AuthenticatedEncryption (Algorithm)"]
        T3["<b>ENCRYPT</b><br/>Encrypt"]
        T4["<b>128</b><br/>TagLength"]
        T1 --- T1M
        T1 --- T2
        T1 --- T3
        T3 --- T4
    end

    D1 -.->|"UNKNOWN + CCM"| T1
    D2 -.->|"AES"| T2
    D3 -.->|"ENCRYPT"| T3
    D4 -.->|"128"| T4

    classDef detected fill:#7cbdf0,stroke:#4a90d9,color:#000
    classDef translated fill:#7dc47d,stroke:#4a9e4a,color:#000
    class D1,D2,D3,D4 detected
    class T1,T1M,T2,T3,T4 translated
```

*This diagram represents the node-by-node translation process. In blue, we have the tree of detected values. The dotted arrows show that each detected value gets independently translated into some translated value(s), in green. Note that we translate `CCMBlockCipher` into an `UNKNOWN` authenticated encryption node with a `CCM` mode node, to avoid having the mode as the parent of the algorithm (`AES`), which will make the next step (reorganization) a bit simpler. At the end of the node-by-node translation process, we have a tree of translated values (right part of the diagram) which is composed of each translated value, linked with the same ordering as the tree of detected values. This current result is not satisfying, and we will explain next how we can reorganize this tree of translated values.*

## Reorganizing the translation tree

The main limitation of this node-by-node translation approach is that we do not have much control over the order of the tree structure of the detected values (which is determined by the structure of your cryptographic library) and consequently not over the tree structure of the translated values.
This is why, in some cases, we introduce another step after the translation, to reorganize the tree of translated values to correctly represent its content.
Note that this reorganization step is not strictly necessary: for example, in the JCA cryptography library in Java, the translated trees immediately have the correct shape (because of how the library is structured).
But this is for example not the case for Java's BouncyCastle library.

### Specification 

We therefore introduce a way to specify *reorganization rules*, using a builder pattern specified with the [`IReorganizerRule`](../mapper/src/main/java/com/ibm/mapper/reorganizer/IReorganizerRule.java) interface.
Like for detection rules, we provide below a *regex-like* specification indicating how you can order the construction steps to reorganize a translation tree.
It contains these (same) two *regex-like* syntax elements:
- `[ ... ]?`: an optional builder statement
- `A | B` indicates that exactly one of A or B must be chosen

```java
new ReorganizerRuleBuilder()
    .createReorganizerRule()
    .forNodeKind(kind)
    [.forNodeValue(value)]
    [.includingChildren(children) | .withAnyNonNullChildren()]
    [.withDetectionCondition(detectionConditionFunction)]
    .perform(performFunction) | .noAction()
```

### Detailed explanations

Writing a reorganization rule starts with instantiating a new [`ReorganizerRuleBuilder`](../mapper/src/main/java/com/ibm/mapper/reorganizer/builder/ReorganizerRuleBuilder.java) and calling its `createReorganizerRule()` method.

Given a translation tree, the first goal is to check if this tree should be reorganized by this rule.
The rule therefore defines a pattern which will be checked against the tree: if there is a match between this tree and the reorganization rule, then the reorganization will be applied.
This pattern starts by specifying the kind (= type) of a node that should be in the translation tree using `forNodeKind(Class<? extends INode> kind)`.
Then, a specific node value can optionally be specified using `forNodeValue(String value)`.

This pattern currently identifies a single node, but we can (optionally) define a more specific pattern identifying a subtree, by defining what the children of this node should be like.
Using `includingChildren(List<IReorganizerRule> children)`, you can include other reorganizer specifications that have to be satisfied by some children of the current node. Note that you can recursively create children rules, meaning that you can specify a tree pattern of an arbitrary size.
Alternatively, you can use `withAnyNonNullChildren()` to simply guarantee that your node has at least one node child.

A last optional step specifying the pattern is to require any other condition, using `withDetectionCondition(Function3<INode, INode, List<INode>, Boolean> detectionConditionFunction)`[^1].

[^1]: `Function3` is defined as: `@FunctionalInterface public interface Function3<A1, A2, A3, R> {R apply(A1 one, A2 two, A3 three);}`

The parameter of `withDetectionCondition` is a function `(node, parent, roots) -> bool` taking the current node, its parent and the root nodes of the translation tree, and returning a boolean specifying whether the pattern is satisfied.
This step can be used to define more specific tree patterns than simply relying on a fixed pattern based on the nodes kinds, values and children.

Finally, while all the previous steps were specifying the tree pattern, we have to define the reorganization action that is performed in case of a pattern match, using `perform(Function3<INode, INode, List<INode>, List<INode>> performFunction)`.
It is also a function `(node, parent, roots) -> updatedRoots` taking the current node, its parent and the root nodes of the translation tree, but returning an updated list of root nodes representing the translation tree with the reorganization applied.
Alternatively, it is also possible to use `noAction()` to not define a reorganization action. This is typically the case when defining children reorganization rules in `includingChildren(List<IReorganizerRule> children)`, that are just used to define a pattern.

### Example

Let's suppose that we obtained the following translation tree. These are the correctly translated values, but the message digest should be part of the OAEP. This is therefore a reorganization problem.
```
(BlockCipher) RSA
   └─ (OptimalAsymmetricEncryptionPadding) OAEP
   └─ (MessageDigest) SHA-3
```
This is the target translation that we want to obtain after reorganization:
```
(BlockCipher) RSA
   └─ (OptimalAsymmetricEncryptionPadding) OAEP
      └─ (MessageDigest) SHA-3
```

To do so, we define the following reorganization rule:
```java
new ReorganizerRuleBuilder()
    .createReorganizerRule()
    .forNodeKind(BlockCipher.class)
    .includingChildren(
        List.of(
            new ReorganizerRuleBuilder()
                .createReorganizerRule()
                .forNodeKind(OptimalAsymmetricEncryptionPadding.class)
                .noAction(),
            new ReorganizerRuleBuilder()
                .createReorganizerRule()
                .forNodeKind(MessageDigest.class)
                .noAction()))
    .perform(
        (node, parent, roots) -> {
            INode oaepChild =
                node.getChildren()
                    .get(OptimalAsymmetricEncryptionPadding.class);
            INode messageDigestChild =
                node.getChildren().get(MessageDigest.class).deepCopy();

            // Add the message digest under the OAEP node
            oaepChild.append(messageDigestChild);
            // Remove the message digest from the BlockCipher's children
            node.removeChildOfType(MessageDigest.class);

            return roots;
        });
```

In this rule, we first specify our simple pattern: a `BlockCipher` node with `OptimalAsymmetricEncryptionPadding` and `MessageDigest` children.
When this pattern is detected, the perform function simply appends the `MessageDigest` to the `OptimalAsymmetricEncryptionPadding`, and removes the `MessageDigest` from the children of the `BlockCipher`.

### Having multiple reorganization rules

When you define multiple reorganization rules for your language, you may introduce reorganization conflicts leading to unexpected results or infinite loops.
It is therefore crucial that you understand how these reorganization rules are applied to prevent undesirable consequences.

Reorganization rules are applied according to the logic described in the [`Reorganizer`](../mapper/src/main/java/com/ibm/mapper/reorganizer/Reorganizer.java) class of the `mapper` module.
We iterate on the nodes of the translation tree with a [breadth-first search](https://en.wikipedia.org/wiki/Breadth-first_search) (BFS), and we check for each node if it matches with a reorganization rule.
If it matches, we stop the BFS, and we apply the reorganization and return the updated translation tree (described by its list of root nodes).
We then continue by starting a new BFS on the updated translation tree, starting from the new roots.
This process ends once no reorganization rule matches with the current translation tree in a BFS iteration.

Ideally, you should write your reorganization rules so that the order in which they are applied does not matter.
But if you truly need to assume a fixed ordering, know that the reorganization rules are applied in the list order that you define in the class listing them all ([`JavaReorganizerRules`](../java/src/main/java/com/ibm/plugin/translation/reorganizer/JavaReorganizerRules.java) in Java).

```mermaid
flowchart LR
    subgraph S1["Initial translation tree"]
        direction TB
        A1["<i>UNKNOWN</i><br/>AuthenticatedEncryption (Algorithm)"]
        A2["<b>CCM</b><br/>Mode"]
        A3["<b>AES</b><br/>AuthenticatedEncryption (Algorithm)"]
        A4["<b>ENCRYPT</b><br/>Encrypt"]
        A5["<b>128</b><br/>TagLength"]
        A1 --- A2
        A1 --- A3
        A1 --- A4
        A4 --- A5
    end

    subgraph S2["After rule 1"]
        direction TB
        B1["<b>AES</b><br/>AuthenticatedEncryption (Algorithm)"]
        B2["<b>CCM</b><br/>Mode"]
        B3["<b>ENCRYPT</b><br/>Encrypt"]
        B4["<b>128</b><br/>TagLength"]
        B1 --- B2
        B1 --- B3
        B3 --- B4
    end

    subgraph S3["Reorganized translation tree"]
        direction TB
        C1["<b>AES</b><br/>AuthenticatedEncryption (Algorithm)"]
        C2["<b>CCM</b><br/>Mode"]
        C3["<b>ENCRYPT</b><br/>Encrypt"]
        C4["<b>128</b><br/>TagLength"]
        C1 --- C2
        C1 --- C3
        C1 --- C4
    end

    S1 == "reorganization rule 1" ==> S2
    S2 == "reorganization rule 2" ==> S3

    classDef translated fill:#7dc47d,stroke:#4a9e4a,color:#000
    class A1,A2,A3,A4,A5,B1,B2,B3,B4,C1,C2,C3,C4 translated
```

*This diagram follows the previous one, and starts with the translation tree we obtained before. It shows how we can apply two reorganization rules to this tree to obtain a final translation tree whose structure follows our expectations. **Rule 1**: if we have an unknown `AuthenticatedEncryption` (node 1), check if it has an `AuthenticatedEncryption` child (node 2), and if so replace node 1's value by node 2's value, then delete node 2. **Rule 2**: if we have any kind of node (node 1) below an `Encrypt` (node 2), move node 1 under node 2's parent. In this example, the two reorganization rules are applied in an arbitrary order: notice that we would obtain the same final translation tree if we would apply the two reorganization rules in the opposite order.*
