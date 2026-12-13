# Consumer rules for apps that minify with R8 / ProGuard.
#
# The C++ glue (cpp-adapter.cpp) finds this module's native methods over
# JNI by their exact class and method names, so they must not be renamed.
-keep class io.github.pbonard.reactnativemls.** { *; }
