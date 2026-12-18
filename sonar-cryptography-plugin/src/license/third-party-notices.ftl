<#--
  Template for license-maven-plugin's add-third-party goal. It lists the
  third-party libraries bundled by the selected language profiles. Apache-2.0
  libraries share META-INF/LICENSE.txt. Every other library needs an entry in
  licenseTexts; the build fails if one is missing.
-->
<#assign licenseTexts = {
  "org.slf4j:slf4j-api": "META-INF/third-party/licenses/slf4j-api-LICENSE.txt",
  "com.github.package-url:packageurl-java": "META-INF/third-party/licenses/packageurl-java-LICENSE.txt",
  "org.codehaus.woodstox:stax2-api": "META-INF/third-party/licenses/stax2-api-LICENSE.txt",
  "org.antlr:antlr4-runtime": "included in the C# module notices below",
  "io.github.fynnth:cbomkit-csharp-parser": "META-INF/third-party/cbomkit-csharp-parser/LICENSE.txt"
}>
Sonar Cryptography Plugin Third-Party Notices

Independently authored Sonar Cryptography Plugin code is licensed under the
Apache License 2.0. See META-INF/LICENSE.txt. Third-party components keep
their own licenses. The libraries below are those this JAR bundles for its
selected language profiles. Language modules that bundle further components,
or that need more than a license text, append their own notices after this
section.
<#list licenseMap as e>
<#assign license = e.getKey()>
<#assign projects = e.getValue()>
<#if projects?size gt 0>

${license}

<#if license == "Apache-2.0">
The license text is included at META-INF/LICENSE.txt. The libraries' NOTICE
files are merged into META-INF/NOTICE.

</#if>
<#list projects as p>
<#assign key = p.groupId + ":" + p.artifactId>
  ${key}:${p.version}
<#if license != "Apache-2.0">
<#if !(licenseTexts[key]??)>
<#stop "No license text is mapped for ${key} (${license}). Add it to sonar-cryptography-plugin/src/license/third-party-notices.ftl.">
</#if>
    License text: ${licenseTexts[key]}
</#if>
<#if key == "com.fasterxml.jackson.core:jackson-core">
    Embeds FastDoubleParser and Schubfach under the MIT License. See
    META-INF/FastDoubleParser-LICENSE, META-INF/FastDoubleParser-ThirdParty-LICENSE
    and META-INF/Schubfach-LICENSE.
</#if>
</#list>
</#if>
</#list>

