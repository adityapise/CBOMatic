package dev.droidcbom.demobank

import okhttp3.ResponseBody
import retrofit2.Call
import retrofit2.http.GET

/** Retrofit service of the demo bank. */
interface BankApi {
    @GET("v1/balance")
    fun balance(): Call<ResponseBody>
}
