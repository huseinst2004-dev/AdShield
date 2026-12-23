// ملف البناء الجذري: يعرّف الإضافات فقط ولا يطبّقها (تُطبَّق في :app)
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.ksp) apply false
}
