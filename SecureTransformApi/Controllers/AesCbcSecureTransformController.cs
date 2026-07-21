using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureTransformApi.Contracts.Transform;
using SecureTransformApi.Services.Cryptography;

namespace SecureTransformApi.Controllers
{
    
    [ApiController]
    [Authorize]
    [Route("api/aescbc-secure-transform")]
    public sealed class AesCbcSecureTransformController : ControllerBase
    {
        private const int MaximumBatchSize = 1000;
        private readonly ISecureTransformService _secureTransformService;
        private readonly IAesCbcSecureTransformService _aesMacsecureTransformService;

        public AesCbcSecureTransformController(ISecureTransformService secureTransformService, IAesCbcSecureTransformService aesMacsecureTransformService)
        {
            _secureTransformService = secureTransformService;
            _aesMacsecureTransformService = aesMacsecureTransformService;
        }

        [HttpPost("encrypt")]
        [ProducesResponseType<EncryptTextResponse>(StatusCodes.Status200OK)]
        [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
        [ProducesResponseType(StatusCodes.Status401Unauthorized)]
        public ActionResult<EncryptTextResponse> Encrypt(EncryptTextRequest request)
        {
            var encryptedText = _aesMacsecureTransformService.Encrypt(request.PlainText);
            return Ok(new EncryptTextResponse(encryptedText));
        }

        [HttpPost("decrypt")]
        [ProducesResponseType<DecryptTextResponse>(StatusCodes.Status200OK)]
        [ProducesResponseType<ProblemDetails>(StatusCodes.Status400BadRequest)]
        [ProducesResponseType(StatusCodes.Status401Unauthorized)]
        public ActionResult<DecryptTextResponse> Decrypt(DecryptTextRequest request)
        {

            var plainText = _aesMacsecureTransformService.Decrypt(request.EncryptedText);
            return Ok(new DecryptTextResponse(plainText));
        }

        [HttpPost("encrypt-many")]
        [ProducesResponseType<IReadOnlyList<EncryptListItemResponse>>(StatusCodes.Status200OK)]
        [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
        [ProducesResponseType(StatusCodes.Status401Unauthorized)]
        public ActionResult<IReadOnlyList<EncryptListItemResponse>> EncryptMany(
            [FromBody] IReadOnlyList<EncryptListItemRequest> items)
        {
            var validationError = ValidateBatch(items.Count);
            if (validationError is not null)
            {
                return validationError;
            }

            var result = items
                .Select(item => new EncryptListItemResponse(
                    item.Key,
                    _secureTransformService.Encrypt(item.PlainText)))
                .ToArray();

            return Ok(result);
        }

        [HttpPost("decrypt-many")]
        [ProducesResponseType<IReadOnlyList<DecryptListItemResponse>>(StatusCodes.Status200OK)]
        [ProducesResponseType<ProblemDetails>(StatusCodes.Status400BadRequest)]
        [ProducesResponseType(StatusCodes.Status401Unauthorized)]
        public ActionResult<IReadOnlyList<DecryptListItemResponse>> DecrypMany(
            [FromBody] IReadOnlyList<DecryptListItemRequest> items)
        {
            var validationError = ValidateBatch(items.Count);
            if (validationError is not null)
            {
                return validationError;
            }

            var result = items
                .Select(item => new DecryptListItemResponse(
                    item.UserId,
                    _secureTransformService.Decrypt(item.EncryptedText)))
                .ToArray();

            return Ok(result);
        }

        private ActionResult? ValidateBatch(int itemCount)
        {
            if (itemCount == 0)
            {
                ModelState.AddModelError("items", "At least one item is required.");
                return ValidationProblem(ModelState);
            }

            if (itemCount > MaximumBatchSize)
            {
                ModelState.AddModelError(
                    "items",
                    $"A maximum of {MaximumBatchSize} items is allowed per request.");
                return ValidationProblem(ModelState);
            }

            return null;
        }
    }


}
